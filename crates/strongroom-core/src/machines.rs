//! Lifecycle state machines for persisted entities.
//!
//! Each machine is declared once through [`persisted_machine!`], which expands to a
//! `state_machines` typestate + dynamic machine and teaches its generated
//! `<Name>State` enum to round-trip through a Postgres `text` column by variant name
//! (the values the schema's `CHECK` constraints list).

use std::fmt;
use std::str::FromStr;

use state_machines::{DynamicError, DynamicMachine};
use thiserror::Error;

/// Declares a persisted state machine.
///
/// `macro_rules!` cannot concatenate identifiers, so the names `state_machine!`
/// derives from `name` (`<Name>State`, `<Name>Event`, `Dynamic<Name>`) are spelled
/// out by the caller.
macro_rules! persisted_machine {
    (
        name: $name:ident,
        state: $state:ident,
        event: $event:ident,
        dynamic: $dynamic:ident,
        initial: $initial:ident,
        states: [$($variant:ident),+ $(,)?],
        events $events:tt
    ) => {
        ::state_machines::state_machine! {
            name: $name,
            dynamic: true,
            initial: $initial,
            states: [$($variant),+],
            events $events
        }

        impl $crate::machines::PersistedState for $state {
            type Machine = $dynamic<()>;

            const ALL: &'static [Self] = &[$(Self::$variant),+];

            fn machine(self) -> Self::Machine {
                $dynamic::new_init_state((), self)
            }
        }

        impl ::std::str::FromStr for $state {
            type Err = $crate::machines::UnknownState;

            fn from_str(value: &str) -> ::std::result::Result<Self, Self::Err> {
                match value {
                    $(stringify!($variant) => Ok(Self::$variant),)+
                    _ => Err($crate::machines::UnknownState::new(stringify!($name), value)),
                }
            }
        }

        impl ::sqlx::Type<::sqlx::Postgres> for $state {
            fn type_info() -> ::sqlx::postgres::PgTypeInfo {
                <str as ::sqlx::Type<::sqlx::Postgres>>::type_info()
            }

            fn compatible(ty: &::sqlx::postgres::PgTypeInfo) -> bool {
                <str as ::sqlx::Type<::sqlx::Postgres>>::compatible(ty)
            }
        }

        impl<'r> ::sqlx::Decode<'r, ::sqlx::Postgres> for $state {
            fn decode(
                value: ::sqlx::postgres::PgValueRef<'r>,
            ) -> ::std::result::Result<Self, ::sqlx::error::BoxDynError> {
                Ok(<&'r str as ::sqlx::Decode<'r, ::sqlx::Postgres>>::decode(value)?.parse()?)
            }
        }

        impl ::sqlx::Encode<'_, ::sqlx::Postgres> for $state {
            fn encode_by_ref(
                &self,
                buf: &mut ::sqlx::postgres::PgArgumentBuffer,
            ) -> ::std::result::Result<::sqlx::encode::IsNull, ::sqlx::error::BoxDynError> {
                <&str as ::sqlx::Encode<'_, ::sqlx::Postgres>>::encode(self.name(), buf)
            }
        }
    };
}

pub mod account;
pub mod app_grant;
pub mod credential;
pub mod device;
pub mod identity;
pub mod session;
pub mod token;

/// A machine state stored by variant name, with transitions enforced by its machine.
pub trait PersistedState:
    Copy + Eq + fmt::Debug + fmt::Display + FromStr<Err = UnknownState> + 'static
{
    /// Dynamic machine driving this state.
    type Machine: DynamicMachine<State = Self, Error = DynamicError>;

    /// Every state, in declaration order.
    const ALL: &'static [Self];

    /// Rebuilds a machine resting in `self`.
    fn machine(self) -> Self::Machine;

    /// Applies `event` to `self` and returns the resulting state.
    ///
    /// # Errors
    ///
    /// Returns [`DynamicError::InvalidTransition`] when `event` is not allowed from `self`.
    fn apply(self, event: <Self::Machine as DynamicMachine>::Event) -> Result<Self, DynamicError> {
        let mut machine = self.machine();
        machine.handle(event)?;
        Ok(machine.state())
    }
}

/// A stored state name the machine does not declare.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown {machine} state `{value}`")]
pub struct UnknownState {
    pub machine: &'static str,
    pub value: Box<str>,
}

impl UnknownState {
    fn new(machine: &'static str, value: &str) -> Self {
        Self { machine, value: value.into() }
    }
}

#[cfg(test)]
mod tests;
