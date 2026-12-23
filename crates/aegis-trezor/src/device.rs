//! What a Features message says about the device (brief §6), and the backup
//! fields read before a backup check (§8).

use alloc::vec::Vec;

use crate::wire::{need, BodyError, Fields};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    One,
    T,
    Safe3,
    Safe5,
}

/// Major, minor, patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Firmware(pub u32, pub u32, pub u32);

impl Model {
    /// The oldest firmware the brief allows for this model (§6): the first
    /// with Taproot on the Model One, the first public release that can group
    /// addresses on the others. A model's own minimum, set when it is tested,
    /// may be higher and never lower.
    pub fn oldest_firmware(self) -> Firmware {
        match self {
            Model::One => Firmware(1, 10, 4),
            Model::T | Model::Safe3 | Model::Safe5 => Firmware(2, 6, 3),
        }
    }

    /// Whether the device shows addresses in groups of four. The Model One
    /// does not, so the phone must say so when it asks for a comparison.
    pub fn groups_addresses(self) -> bool {
        self != Model::One
    }
}

/// A device that passed the checks of §6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub model: Model,
    pub firmware: Firmware,
    /// Whether a passphrase is in use. `None` is unknown (the device leaves it
    /// out while locked), and must never be shown as "no passphrase".
    pub passphrase: Option<bool>,
}

/// Why a device was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRefusal {
    /// A model this crate does not know, or no model at all.
    UnknownModel,
    /// In bootloader mode.
    Bootloader,
    /// No seed on the device.
    NotSetUp,
    /// Older than [`Model::oldest_firmware`].
    FirmwareTooOld(Model, Firmware),
    /// The Model One takes backup words on the host, which the phone never does.
    NoBackupCheck,
    /// Not the model and firmware that answered earlier in this session.
    Changed,
}

/// Why a backup check was not started (§8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupRefusal {
    /// The device is locked, or did not say.
    Locked,
    /// The device has not been backed up yet: the owner should make a backup.
    NotBackedUp,
    /// An earlier backup was interrupted.
    Unfinished,
    /// The seed was created without a backup.
    NoBackup,
    /// A recovery, a check or another backup is already under way. The owner
    /// must finish or cancel it on the device.
    Busy,
    /// A field is missing or has a value the brief does not list.
    Unclear,
}

pub(crate) struct Features {
    model: Option<Model>,
    firmware: Firmware,
    bootloader: bool,
    passphrase: Option<bool>,
    set_up: bool,
    unlocked: Option<bool>,
    capabilities: Vec<u32>,
    backup_state: Option<u32>,
    unfinished: Option<bool>,
    no_backup: Option<bool>,
    recovery: Option<u32>,
}

/// Passphrase entry on the device.
const PASSPHRASE_ENTRY: u32 = 17;

impl Features {
    pub fn parse(body: &[u8]) -> Result<Features, BodyError> {
        let f = Fields::parse(body)?;
        let (old_name, name) = (f.bytes(21)?, f.bytes(44)?);
        // The internal name decides when it is there.
        let model = match (name, old_name) {
            (Some(b"T1B1"), _) => Some(Model::One),
            (Some(b"T2T1"), _) => Some(Model::T),
            (Some(b"T2B1" | b"T3B1"), _) => Some(Model::Safe3),
            (Some(b"T3T1"), _) => Some(Model::Safe5),
            (Some(_), _) => None,
            (None, Some(b"1")) => Some(Model::One),
            (None, Some(b"T")) => Some(Model::T),
            (None, _) => None,
        };
        Ok(Features {
            model,
            firmware: Firmware(
                need(2, f.int(2)?)?,
                need(3, f.int(3)?)?,
                need(4, f.int(4)?)?,
            ),
            bootloader: f.flag(5)?.unwrap_or(false),
            passphrase: f.flag(8)?,
            set_up: need(12, f.flag(12)?)?,
            unlocked: f.flag(16)?,
            capabilities: f.ints(30)?,
            backup_state: f.int(19)?,
            unfinished: f.flag(27)?,
            no_backup: f.flag(28)?,
            recovery: f.int(29)?,
        })
    }

    pub fn device(&self) -> Result<Device, DeviceRefusal> {
        let model = self.model.ok_or(DeviceRefusal::UnknownModel)?;
        if self.bootloader {
            return Err(DeviceRefusal::Bootloader);
        }
        if !self.set_up {
            return Err(DeviceRefusal::NotSetUp);
        }
        if self.firmware < model.oldest_firmware() {
            return Err(DeviceRefusal::FirmwareTooOld(model, self.firmware));
        }
        Ok(Device {
            model,
            firmware: self.firmware,
            passphrase: self.passphrase,
        })
    }

    pub fn takes_passphrase(&self) -> bool {
        self.capabilities.contains(&PASSPHRASE_ENTRY)
    }

    /// The table in §8. `set_up` was already required by [`Features::device`].
    pub fn backup_ready(&self) -> Result<(), BackupRefusal> {
        use BackupRefusal::*;
        if self.unlocked != Some(true) {
            return Err(Locked);
        }
        match self.backup_state {
            Some(0) => {}
            Some(1) => return Err(NotBackedUp),
            Some(2) => return Err(Busy),
            _ => return Err(Unclear),
        }
        match self.unfinished {
            Some(false) => {}
            Some(true) => return Err(Unfinished),
            None => return Err(Unclear),
        }
        match self.no_backup {
            Some(false) => {}
            Some(true) => return Err(NoBackup),
            None => return Err(Unclear),
        }
        match self.recovery {
            Some(0) => Ok(()),
            Some(1 | 2) => Err(Busy),
            _ => Err(Unclear),
        }
    }
}
