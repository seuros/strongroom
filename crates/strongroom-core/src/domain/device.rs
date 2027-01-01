use std::fmt;
use std::str::FromStr;

use thiserror::Error;

/// Longest accepted device identifier or label, as the schema bounds them.
pub const MAX_BYTES: usize = 128;

/// Why a device declaration cannot be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeviceError {
    #[error("device id or label is empty, oversized or contains control characters")]
    Invalid,
    #[error("unknown device kind")]
    UnknownKind,
}

/// What a device is, as the application describes it. The `device_kind` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Browser,
    Native,
    Cli,
    Other,
}

impl DeviceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Native => "native",
            Self::Cli => "cli",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for DeviceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeviceKind {
    type Err = DeviceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "browser" => Ok(Self::Browser),
            "native" => Ok(Self::Native),
            "cli" => Ok(Self::Cli),
            "other" => Ok(Self::Other),
            _ => Err(DeviceError::UnknownKind),
        }
    }
}

/// Whether `value` fits a device identifier or label: 1 to [`MAX_BYTES`]
/// bytes, no control characters.
#[must_use]
pub fn text_valid(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_BYTES && !value.chars().any(char::is_control)
}

/// The device an application says a sign-in comes from.
///
/// Client-supplied and unauthenticated: a label for listing and revocation,
/// never a reason to trust the sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceDeclaration<'a> {
    external_id: &'a str,
    label: &'a str,
    kind: DeviceKind,
}

impl<'a> DeviceDeclaration<'a> {
    /// # Errors
    ///
    /// [`DeviceError::Invalid`] when the identifier or the label is empty,
    /// longer than [`MAX_BYTES`] or contains a control character.
    pub fn new(
        external_id: &'a str,
        label: &'a str,
        kind: DeviceKind,
    ) -> Result<Self, DeviceError> {
        (text_valid(external_id) && text_valid(label))
            .then_some(Self { external_id, label, kind })
            .ok_or(DeviceError::Invalid)
    }

    #[must_use]
    pub const fn external_id(&self) -> &'a str {
        self.external_id
    }

    #[must_use]
    pub const fn label(&self) -> &'a str {
        self.label
    }

    #[must_use]
    pub const fn kind(&self) -> DeviceKind {
        self.kind
    }
}

#[cfg(test)]
mod tests;
