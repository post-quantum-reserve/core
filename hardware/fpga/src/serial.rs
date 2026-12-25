//! A serial port of the operating system, set to 115,200 baud, 8 data bits and no parity.

use crate::Port;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::OFlags;
use rustix::termios::{
    speed, tcdrain, tcflush, tcgetattr, tcsetattr, ControlModes, OptionalActions, QueueSelector,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

pub struct Serial(File);

impl Serial {
    pub fn open(path: &Path) -> io::Result<Serial> {
        let port = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(OFlags::NOCTTY.bits() as i32)
            .open(path)?;
        let mut settings = tcgetattr(&port)?;
        // Every byte as it is: no line editing, control characters, echo or flow control.
        settings.make_raw();
        settings.control_modes |= ControlModes::CLOCAL | ControlModes::CREAD;
        settings.control_modes -= ControlModes::CSTOPB | ControlModes::CRTSCTS;
        settings.set_speed(speed::B115200)?;
        tcsetattr(&port, OptionalActions::Now, &settings)?;
        tcflush(&port, QueueSelector::IOFlush)?;
        Ok(Serial(port))
    }
}

impl Port for Serial {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }

    fn receive(&mut self, buffer: &mut [u8], wait: Duration) -> io::Result<usize> {
        let wait = Timespec::try_from(wait).map_err(io::Error::other)?;
        let mut ports = [PollFd::new(&self.0, PollFlags::IN)];
        if poll(&mut ports, Some(&wait))? == 0 {
            return Ok(0);
        }
        match self.0.read(buffer)? {
            0 => Err(io::Error::other("the serial port was closed")),
            count => Ok(count),
        }
    }

    fn quiet(&mut self, time: Duration) -> io::Result<()> {
        tcdrain(&self.0)?;
        std::thread::sleep(time);
        Ok(())
    }
}
