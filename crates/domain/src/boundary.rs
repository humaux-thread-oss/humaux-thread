//! `domain::boundary` — ADR-0003 second-round correction: the disclosure-ledger judgment is a
//!   question of who processes the data.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::disclosure, domain::egress, infra-cell::resource, tests]
//! Invariants: []
//! Spec: Baseline §7.3; §7.4; §83.4; ADR-0003
//!
//! ADR-0003 / EDPB 07/2020: Determine disclosure by the recipient's legal identity even when the network route is private.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkRouteClass {
    SameProcess,
    /// §83.4: Intra-Cell routes resolve within the Cell's own CIDR or service IPs.
    IntraCell,
    InterCell,
    ExternalNetwork,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientClass {
    /// §83.4: A Cell's own Layer 1B resources are operated by the same legal entity.
    SameEntityResource,
    /// ADR-0003: The customer controls the resource's processing terms.
    CustomerControlledResource,
    /// GDPR Art. 28: A separate legal entity processing data on Humaux's instructions.
    ExternalProcessor,
    /// §7.4: Independent recipients have different deletion-propagation duties from processors.
    ExternalIndependentRecipient,
}

pub fn requires_disclosure_record(recipient: RecipientClass) -> bool {
    matches!(
        recipient,
        RecipientClass::ExternalProcessor | RecipientClass::ExternalIndependentRecipient
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_entity_resource_does_not_require_disclosure() {
        assert!(!requires_disclosure_record(
            RecipientClass::SameEntityResource
        ));
    }

    #[test]
    fn customer_controlled_resource_does_not_require_disclosure() {
        assert!(!requires_disclosure_record(
            RecipientClass::CustomerControlledResource
        ));
    }

    #[test]
    fn external_processor_requires_disclosure() {
        assert!(requires_disclosure_record(
            RecipientClass::ExternalProcessor
        ));
    }

    #[test]
    fn external_independent_recipient_requires_disclosure() {
        assert!(requires_disclosure_record(
            RecipientClass::ExternalIndependentRecipient
        ));
    }

    /// ADR-0003: See `reserve_rejects_a_non_recipient_classified_purpose_before_any_write` for the write-boundary check.
    #[test]
    fn external_processor_over_an_intra_cell_shaped_route_still_requires_disclosure() {
        assert!(requires_disclosure_record(
            RecipientClass::ExternalProcessor
        ));
    }

    #[test]
    fn same_entity_resource_over_an_external_network_shaped_route_still_skips_disclosure() {
        assert!(!requires_disclosure_record(
            RecipientClass::SameEntityResource
        ));
    }
}
