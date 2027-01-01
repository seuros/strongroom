//! The device an application declares on a request that issues a session.
//!
//! Declared on the request that issues the session (the second-factor answer,
//! not the password step), validated before anything is verified, and linked
//! once the session exists. A sign-in never fails because its device could
//! not be linked.

use serde::Deserialize;
use strongroom_core::auth::device::link_device;
use strongroom_core::domain::device::DeviceDeclaration;
use uuid::Uuid;

use super::{ApiError, PublicState, StatusCode};

const INVALID_DEVICE: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid_device");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviceBody {
    id: String,
    label: String,
    kind: String,
}

/// Bodies that are decoded elsewhere, strictly: only their `device` is read here.
#[derive(Deserialize)]
struct Carrier {
    #[serde(default)]
    device: Option<DeviceBody>,
}

impl DeviceBody {
    /// The device member of a body another decoder owns.
    pub(super) fn peek(bytes: &[u8]) -> Result<Option<Self>, ApiError> {
        serde_json::from_slice::<Carrier>(bytes)
            .map(|carrier| carrier.device)
            .map_err(|_| ApiError::INVALID_JSON)
    }
}

/// The declaration a body carries, if any.
pub(super) fn declared(
    body: Option<&DeviceBody>,
) -> Result<Option<DeviceDeclaration<'_>>, ApiError> {
    body.map(|device| {
        let kind = device.kind.parse().map_err(|_| INVALID_DEVICE)?;
        DeviceDeclaration::new(&device.id, &device.label, kind).map_err(|_| INVALID_DEVICE)
    })
    .transpose()
}

/// What became of a sign-in's device.
pub(super) enum Link {
    /// The request declared none: the response says nothing about devices.
    Undeclared,
    /// Declared; `None` when it was not linked (a revoked device, or too many).
    Declared(Option<Uuid>),
}

impl Link {
    pub(super) const fn is_undeclared(&self) -> bool {
        matches!(self, Self::Undeclared)
    }
}

impl serde::Serialize for Link {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Declared(Some(id)) => serializer.serialize_some(id),
            Self::Undeclared | Self::Declared(None) => serializer.serialize_none(),
        }
    }
}

/// Links a just-issued session to the device its request declared.
pub(super) async fn link(
    state: &PublicState,
    session_id: Uuid,
    device: Option<DeviceDeclaration<'_>>,
) -> Result<Link, ApiError> {
    let Some(device) = device else { return Ok(Link::Undeclared) };
    Ok(Link::Declared(state.db.run(|db| link_device(db, session_id, &device)).await?))
}
