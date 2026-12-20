use crate::layout::Layout;
use std::io;

#[repr(C)]
#[derive(Default)]
pub(super) struct FullSizeInformation {
    total_units: i64,
    caller_available_units: i64,
    actual_available_units: i64,
    sectors_per_unit: u32,
    bytes_per_sector: u32,
}

impl FullSizeInformation {
    pub(super) fn require_space(self, layout: Layout, metadata_bytes: u64) -> io::Result<()> {
        if self.sectors_per_unit == 0
            || self.bytes_per_sector == 0
            || self.caller_available_units < 0
            || self.caller_available_units > self.actual_available_units
            || self.caller_available_units > self.total_units
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let available = self.caller_available_units as u128
            * u128::from(self.sectors_per_unit)
            * u128::from(self.bytes_per_sector);
        if u128::from(layout.size()) + u128::from(metadata_bytes) > available {
            return Err(io::ErrorKind::StorageFull.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constrained() -> FullSizeInformation {
        FullSizeInformation {
            total_units: 100,
            caller_available_units: 2,
            actual_available_units: 75,
            sectors_per_unit: 8,
            bytes_per_sector: 512,
        }
    }

    #[test]
    fn caller_quota_must_cover_the_file_and_metadata() {
        let layout = Layout::new(4097).unwrap();
        constrained().require_space(layout, 4095).unwrap();
        for metadata in [4096, u64::MAX] {
            assert_eq!(
                constrained()
                    .require_space(layout, metadata)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::StorageFull
            );
        }
    }

    #[test]
    fn unknown_capacity_rejects_even_an_empty_transfer() {
        for info in [
            FullSizeInformation {
                caller_available_units: -1,
                ..constrained()
            },
            FullSizeInformation {
                actual_available_units: 1,
                ..constrained()
            },
            FullSizeInformation {
                total_units: 1,
                ..constrained()
            },
            FullSizeInformation {
                sectors_per_unit: 0,
                ..constrained()
            },
            FullSizeInformation {
                bytes_per_sector: 0,
                ..constrained()
            },
        ] {
            assert_eq!(
                info.require_space(Layout::new(0).unwrap(), 0)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
