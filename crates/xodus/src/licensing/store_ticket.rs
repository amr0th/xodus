//! Normalize MSA tickets only at Microsoft Store request boundaries.
//!
//! STS delegationcompact tickets are stored as `d=` for Xbox authentication.
//! Store services reject that form. As a beneficiary, Collections answers
//! InvalidMsaTicketFormat, and takes the compact form `t=<opaque payload>&p=`.
//! As the device ticket in `Authorization`, Collections answers 401
//! InvalidDeviceToken and licensing answers 401; there the bare payload is
//! sent (see `device_ticket`). Preserve encoding and padding, and keep stored
//! credentials unchanged.

/// A user ticket for a Store beneficiary (`identityValue`).
pub fn user_ticket(ticket: String) -> String {
    match ticket.strip_prefix("d=") {
        Some(value) if !value.is_empty() => {
            if value.contains("&p=") {
                format!("t={value}")
            } else {
                format!("t={value}&p=")
            }
        }
        _ => ticket,
    }
}

/// The device ticket for a Store request's Authorization header.
///
/// Since 2026-12 live.com answers the device exchange with a delegationcompact
/// ticket, stored as `d=` like the user's. Licensing and Collections refuse
/// `d=` in Authorization (InvalidDeviceToken) and accept the bare value, which
/// is what Windows sends (xodus-gaming/xodus#256). A `t=` ticket is unchanged.
pub fn device_ticket(ticket: String) -> String {
    match ticket.strip_prefix("d=") {
        Some(value) if !value.is_empty() => value.to_owned(),
        _ => ticket,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delegation_device_ticket_is_sent_bare() {
        assert_eq!(
            device_ticket("d=synthetic+/payload==".into()),
            "synthetic+/payload=="
        );
        for ticket in ["t=synthetic&p=", "", "d=", "synthetic"] {
            assert_eq!(device_ticket(ticket.into()), ticket);
        }
    }

    #[test]
    fn delegation_ticket_becomes_a_store_compact_ticket() {
        assert_eq!(
            user_ticket("d=synthetic+/payload==".into()),
            "t=synthetic+/payload==&p="
        );
    }

    #[test]
    fn an_existing_compact_ticket_and_its_policy_are_preserved() {
        let ticket = "t=synthetic%2Bpayload%3D&p=existing-policy";
        assert_eq!(user_ticket(ticket.into()), ticket);
    }

    #[test]
    fn an_existing_delegation_policy_is_not_duplicated() {
        assert_eq!(
            user_ticket("d=synthetic&p=policy".into()),
            "t=synthetic&p=policy"
        );
    }

    #[test]
    fn unsupported_and_empty_forms_are_left_for_the_service_to_reject() {
        for ticket in ["", "d=", "synthetic", "t=synthetic", "D=synthetic"] {
            assert_eq!(user_ticket(ticket.into()), ticket);
        }
    }

    #[test]
    fn formatting_a_request_does_not_modify_the_stored_ticket() {
        let stored = "d=synthetic".to_string();
        assert_eq!(user_ticket(stored.clone()), "t=synthetic&p=");
        assert_eq!(stored, "d=synthetic");
    }
}
