//! The only module that talks to OpenCL, and the only one with `unsafe` code.

use crate::{pow_context, Result};
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{
    get_all_devices, Device, CL_DEVICE_TYPE_ACCELERATOR, CL_DEVICE_TYPE_CPU, CL_DEVICE_TYPE_GPU,
};
use opencl3::event::Event;
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_COPY_HOST_PTR, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{cl_device_id, cl_mem_flags, CL_BLOCKING};
use std::sync::{Mutex, PoisonError};

const KERNEL_SOURCE: &str = include_str!("../kernels/pow.cl");

/// Hits that one [`Miner::search`] call can return.
pub const HIT_CAPACITY: usize = 4096;

/// One OpenCL device. Its index in [`list_devices`] is the `--device` number.
#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub name: String,
    pub vendor: String,
    pub driver: String,
    pub compute_units: u32,
    pub is_gpu: bool,
}

fn device_ids() -> Result<Vec<cl_device_id>> {
    // Two threads that start PoCL at the same time can be told that it has no devices.
    static DISCOVERY: Mutex<()> = Mutex::new(());
    let _guard = DISCOVERY.lock().unwrap_or_else(PoisonError::into_inner);
    get_all_devices(CL_DEVICE_TYPE_GPU | CL_DEVICE_TYPE_CPU | CL_DEVICE_TYPE_ACCELERATOR)
        .map_err(|e| format!("no OpenCL driver or device found: {e}").into())
}

fn describe(device: &Device) -> Result<DeviceInfo> {
    Ok(DeviceInfo {
        name: device.name()?.trim().to_string(),
        vendor: device.vendor()?.trim().to_string(),
        driver: device.driver_version()?.trim().to_string(),
        compute_units: device.max_compute_units()?,
        is_gpu: device.dev_type()? & CL_DEVICE_TYPE_GPU != 0,
    })
}

/// Every OpenCL device on this machine.
pub fn list_devices() -> Result<Vec<DeviceInfo>> {
    device_ids()?
        .into_iter()
        .map(|id| describe(&Device::new(id)))
        .collect()
}

/// The kernels, built for one device and one header length.
pub struct Miner {
    // Fields drop in this order: everything made from the context goes before it.
    search: Kernel,
    digests: Kernel,
    compare: Kernel,
    queue: CommandQueue,
    context: Context,
    info: DeviceInfo,
    header_bytes: usize,
}

impl Miner {
    /// Builds the kernels for device number `index` of [`list_devices`].
    pub fn new(index: usize, header_bytes: usize) -> Result<Miner> {
        let ids = device_ids()?;
        let id = *ids
            .get(index)
            .ok_or_else(|| format!("there is no device {index}; {} found", ids.len()))?;
        let device = Device::new(id);
        let info = describe(&device)?;
        let context = Context::from_device(&device)?;
        let queue = CommandQueue::create_default(&context, 0)?;
        let options = format!("-cl-std=CL1.2 -DHEADER_BYTES={header_bytes}");
        let program = Program::create_and_build_from_source(&context, KERNEL_SOURCE, &options)
            .map_err(|log| format!("the kernel did not build on {}:\n{log}", info.name))?;
        Ok(Miner {
            search: Kernel::create(&program, "search")?,
            digests: Kernel::create(&program, "digests")?,
            compare: Kernel::create(&program, "compare")?,
            queue,
            context,
            info,
            header_bytes,
        })
    }

    pub fn info(&self) -> &DeviceInfo {
        &self.info
    }

    pub fn header_bytes(&self) -> usize {
        self.header_bytes
    }

    /// The proof-of-work hashes for `count` counters from `first`, wrapping at 2^64.
    pub fn digests(&self, header: &[u8], first: u64, count: usize) -> Result<Vec<[u8; 32]>> {
        let (header, context) = self.header_inputs(header)?;
        let words = count.checked_mul(4).ok_or("too many hashes for one run")?;
        let out = self.output(&vec![0u64; words])?;
        // SAFETY: the arguments match the kernel's signature, and `out` holds the four words
        // that each of the `count` work items writes.
        let run = unsafe {
            ExecuteKernel::new(&self.digests)
                .set_arg(&header)
                .set_arg(&context)
                .set_arg(&first)
                .set_arg(&out)
                .set_global_work_size(count)
                .enqueue_nd_range(&self.queue)?
        };
        let words = self.read(&out, words, &run)?;
        Ok(words.chunks_exact(4).map(from_words).collect())
    }

    /// Whether each digest meets its target, by the comparison that `search` uses.
    pub fn compare(&self, pairs: &[([u8; 32], [u8; 32])]) -> Result<Vec<bool>> {
        let words: Vec<u64> = pairs
            .iter()
            .flat_map(|(digest, target)| [to_words(digest), to_words(target)])
            .flatten()
            .collect();
        let input = self.input(&words)?;
        let out = self.output(&vec![u32::MAX; pairs.len()])?;
        // SAFETY: the arguments match the kernel's signature. Each work item reads its own eight
        // words of `input` and writes its own word of `out`.
        let run = unsafe {
            ExecuteKernel::new(&self.compare)
                .set_arg(&input)
                .set_arg(&out)
                .set_global_work_size(pairs.len())
                .enqueue_nd_range(&self.queue)?
        };
        self.read(&out, pairs.len(), &run)?
            .into_iter()
            .map(|word| match word {
                0 => Ok(false),
                1 => Ok(true),
                other => Err(format!("compare returned {other}").into()),
            })
            .collect()
    }

    /// The counters among the `count` from `first` whose hash meets `target`, in ascending order
    /// of their distance from `first`. More than [`HIT_CAPACITY`] hits is an error, so that no
    /// hit is lost unnoticed.
    pub fn search(
        &self,
        header: &[u8],
        target: &[u8; 32],
        first: u64,
        count: u32,
    ) -> Result<Vec<u64>> {
        let (header, context) = self.header_inputs(header)?;
        let target = self.input(&to_words(target))?;
        // The hit count, the hits, and one word that the kernel must leave alone.
        let mut initial = vec![0u32; 2 + HIT_CAPACITY];
        initial[1 + HIT_CAPACITY] = u32::MAX;
        let hits = self.output(&initial)?;
        let capacity = HIT_CAPACITY as u32;
        // SAFETY: the arguments match the kernel's signature, and the kernel writes at most
        // `capacity` words after the count in `hits`.
        let run = unsafe {
            ExecuteKernel::new(&self.search)
                .set_arg(&header)
                .set_arg(&context)
                .set_arg(&first)
                .set_arg(&target)
                .set_arg(&hits)
                .set_arg(&capacity)
                .set_global_work_size(count as usize)
                .enqueue_nd_range(&self.queue)?
        };
        let words = self.read(&hits, 2 + HIT_CAPACITY, &run)?;
        if words[1 + HIT_CAPACITY] != u32::MAX {
            return Err("search wrote past the end of its hits".into());
        }
        let found = words[0] as usize;
        if found > HIT_CAPACITY {
            return Err(format!("{found} hits, but only {HIT_CAPACITY} fit: use fewer").into());
        }
        let mut offsets = words[1..1 + found].to_vec();
        offsets.sort_unstable();
        Ok(offsets
            .into_iter()
            .map(|offset| first.wrapping_add(u64::from(offset)))
            .collect())
    }

    /// The header and its proof-of-work context, as the kernels read them.
    fn header_inputs(&self, header: &[u8]) -> Result<(Buffer<u32>, Buffer<u32>)> {
        if header.len() != self.header_bytes {
            return Err(format!(
                "the kernel was built for {} header bytes, got {}",
                self.header_bytes,
                header.len()
            )
            .into());
        }
        let context = pow_context(header);
        Ok((
            self.input(&le_words(header))?,
            self.input(&le_words(&context))?,
        ))
    }

    fn input<T: Copy>(&self, data: &[T]) -> Result<Buffer<T>> {
        self.buffer(CL_MEM_READ_ONLY, data)
    }

    fn output<T: Copy>(&self, initial: &[T]) -> Result<Buffer<T>> {
        self.buffer(CL_MEM_READ_WRITE, initial)
    }

    fn buffer<T: Copy>(&self, access: cl_mem_flags, data: &[T]) -> Result<Buffer<T>> {
        // SAFETY: with CL_MEM_COPY_HOST_PTR the driver copies `data.len()` elements during this
        // call, does not write to them and keeps no pointer to them.
        let buffer = unsafe {
            Buffer::create(
                &self.context,
                access | CL_MEM_COPY_HOST_PTR,
                data.len(),
                data.as_ptr().cast_mut().cast(),
            )?
        };
        Ok(buffer)
    }

    /// Reads `len` elements after `run`, the kernel run that wrote them, and fails if it failed.
    fn read<T: Copy + Default>(
        &self,
        buffer: &Buffer<T>,
        len: usize,
        run: &Event,
    ) -> Result<Vec<T>> {
        let mut data = vec![T::default(); len];
        // SAFETY: the read blocks, so `data` outlives it, and every caller passes the length the
        // buffer was made with. The queue runs commands in order.
        unsafe {
            self.queue
                .enqueue_read_buffer(buffer, CL_BLOCKING, 0, &mut data, &[])?;
        }
        // A run can fail after it was accepted. `out` then still holds its initial values.
        let status = run.command_execution_status()?;
        if status.0 < 0 {
            return Err(format!("the kernel run failed with OpenCL error {}", status.0).into());
        }
        Ok(data)
    }
}

/// A 256-bit big-endian number as four words, most significant first.
fn le_words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect()
}

fn to_words(bytes: &[u8; 32]) -> [u64; 4] {
    let mut words = [0u64; 4];
    for (i, byte) in bytes.iter().enumerate() {
        words[i / 8] = words[i / 8] << 8 | u64::from(*byte);
    }
    words
}

fn from_words(words: &[u64]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (slot, word) in bytes.chunks_exact_mut(8).zip(words) {
        slot.copy_from_slice(&word.to_be_bytes());
    }
    bytes
}
