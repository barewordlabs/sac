//! Disposable facts and disk-backed traversal stack for native physical
//! validation. Every fact is keyed by the complete authenticated occurrence;
//! it says nothing about another locator.
use super::*;
pub(super) use crate::v1::validation::{Fact, Role};

const _: () = {
    assert!(MAX_CHUNK_SIZE + wire::FRAME + 12 * MAX_CHILDREN + 7 < 1 << 24);
};

fn measure(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0])
}

/// The header has already passed frame_span's stored/decoded/child bounds.
pub(super) fn record(span: u32, decoded: u32) -> [u8; 6] {
    let mut bytes = [0; 6];
    bytes[..3].copy_from_slice(&span.to_le_bytes()[..3]);
    bytes[3..].copy_from_slice(&decoded.to_le_bytes()[..3]);
    bytes
}

pub(super) fn record_decoded(bytes: &[u8], span: u32) -> Result<u64> {
    if measure(bytes) != span {
        return Err(corrupt("reachable locator span"));
    }
    Ok(u64::from(measure(&bytes[3..])))
}

pub(super) struct Pending(super::spill::DiskStack<56>);
impl Pending {
    pub fn new(budget: temporary::Budget) -> Result<Self> {
        Ok(Self(super::spill::DiskStack::with_budget(256, budget)?))
    }
    pub fn push(&mut self, reference: ObjectRef, role: Role) -> Result<()> {
        let mut bytes = [0; 56];
        bytes[..44].copy_from_slice(&super::spill::encode_ref(reference));
        bytes[44..].copy_from_slice(&role.encode());
        self.0.push_record(bytes)
    }
    pub fn pop(&mut self) -> Result<Option<(ObjectRef, Role)>> {
        self.0
            .pop_record()?
            .map(|bytes| {
                Ok((
                    super::spill::decode_ref(&bytes[..44])?,
                    Role::decode(&bytes[44..])?,
                ))
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_inventory_retains_maximum_header_bounds_and_full_span_checks() {
        let maximum = ((wire::FRAME + MAX_CHUNK_SIZE + 12 * MAX_CHILDREN + 7) & !7) as u32;
        for (span, decoded) in [(64, 8), (maximum, MAX_CHUNK_SIZE as u32)] {
            let packed = record(span, decoded);
            assert_eq!(packed.len(), 6);
            assert_eq!(record_decoded(&packed, span).unwrap(), u64::from(decoded));
            assert!(record_decoded(&packed, span + 8).is_err());
            assert!(record_decoded(&packed, span + (1 << 24)).is_err());
        }
    }

    #[test]
    fn pending_roles_survive_spill_and_refill_without_losing_large_lengths() {
        let budget = temporary::Budget::new(1 << 20);
        let mut pending = Pending::new(budget.clone()).unwrap();
        for index in 0..1025u64 {
            pending
                .push(
                    ObjectRef {
                        hash: ObjectHash::digest(&index.to_le_bytes()),
                        address: ChunkAddress {
                            offset: 128 + 64 * index,
                            length: 64,
                        },
                    },
                    Role::from_core(schema::CoreRole::Bytes(u64::MAX - index)).unwrap(),
                )
                .unwrap();
        }
        assert!(budget.used() > 0);
        for index in (0..1025u64).rev() {
            let (reference, role) = pending.pop().unwrap().unwrap();
            assert_eq!(reference.hash, ObjectHash::digest(&index.to_le_bytes()));
            assert_eq!(reference.address.offset, 128 + 64 * index);
            assert!(role.check(Fact::decode(&[0, 0, 0, 7])).is_err());
            let _ = (reference, role);
        }
        assert!(pending.pop().unwrap().is_none());
        drop(pending);
        assert_eq!(budget.used(), 0);
    }
}
