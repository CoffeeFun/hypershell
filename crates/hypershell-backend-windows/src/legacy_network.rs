//! Per-account WFP fences for direct traffic. DNS requests made
//! by other Windows services are outside this contract. A future caller
//! must prove the SID is its dedicated account and retain the blocks
//! until the entire job has been reaped.
use std::{
    ffi::OsStr,
    io,
    os::windows::ffi::OsStrExt,
    ptr::{null, null_mut},
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{LocalFree, FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        System::{Com::CoCreateGuid, Rpc::RPC_C_AUTHN_WINNT},
    },
};

#[must_use = "dropping the fence removes its temporary WFP rules"]
pub(crate) struct DirectFence(HANDLE);

impl Drop for DirectFence {
    fn drop(&mut self) {
        // SAFETY: owned dynamic filter-engine session.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn wide(input: &OsStr) -> Vec<u16> {
    input.encode_wide().chain([0]).collect()
}

fn status(code: u32, api: &str) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("{api}: WFP status 0x{code:08x}")))
    }
}

const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

const RETAINED_MARKER: &[u8] = b"hypershell:legacy:account-fence:v1";

fn marker() -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: RETAINED_MARKER.len() as u32,
        data: RETAINED_MARKER.as_ptr().cast_mut(),
    }
}

fn new_key() -> io::Result<GUID> {
    let mut key = GUID::from_u128(0);
    // SAFETY: key is a writable GUID.
    let hr = unsafe { CoCreateGuid(&mut key) };
    if hr < 0 {
        return Err(io::Error::other(format!("CoCreateGuid: 0x{hr:08x}")));
    }
    Ok(key)
}

fn same_key(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Exact keys known before installing session-independent blocks. A trusted
/// controller has to journal them before installing and retire them only after
/// it proves the corresponding account has no runnable workload. Merely
/// losing the controller or its WFP handle does not retire these objects.
/// These are static WFP objects, not boot-time or persistent-across-reboot
/// objects; production must separately handle BFE restart and recovery.
pub(crate) struct RetainedFenceKeys {
    sublayer: GUID,
    filters: [GUID; 4],
}

impl RetainedFenceKeys {
    /// Encodes the sublayer followed by the four layer/filter keys, for the
    /// authenticated controller's durable journal. Do not accept task input.
    pub(crate) fn journal_words(&self) -> [u128; 5] {
        fn word(key: GUID) -> u128 {
            (u128::from(key.data1) << 96)
                | (u128::from(key.data2) << 80)
                | (u128::from(key.data3) << 64)
                | u128::from(u64::from_be_bytes(key.data4))
        }
        let [a, b, c, d] = self.filters;
        [word(self.sublayer), word(a), word(b), word(c), word(d)]
    }

    /// Rebuild only from the trusted journal after the controller verifies
    /// the record's owner and that the workload cannot still run.
    pub(crate) fn from_journal_words(words: [u128; 5]) -> io::Result<Self> {
        for (index, value) in words.iter().enumerate() {
            if *value == 0 || words[..index].contains(value) {
                return Err(io::Error::other(
                    "invalid or duplicate recorded Legacy WFP key",
                ));
            }
        }
        let [sublayer, a, b, c, d] = words.map(GUID::from_u128);
        Ok(Self {
            sublayer,
            filters: [a, b, c, d],
        })
    }

    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            sublayer: new_key()?,
            filters: [new_key()?, new_key()?, new_key()?, new_key()?],
        })
    }

    pub(crate) fn install(&self, account_sid: &str) -> io::Result<()> {
        // Transaction commits before closing this non-dynamic engine session.
        drop(install_block(account_sid, Some(self))?);
        Ok(())
    }

    /// Trusted recovery primitive. The caller owns this exact recorded lease
    /// and has confirmed the job has no remaining processes. Never call this
    /// from a drop handler which might run while a task is still executing.
    pub(crate) fn retire_after_reap(&self) -> io::Result<()> {
        let engine = open_engine(false)?;
        // SAFETY: live engine has an exclusive transaction; WFP owns returned
        // query buffers until their local RAII release.
        unsafe {
            status(FwpmTransactionBegin0(engine.0, 0), "FwpmTransactionBegin0")?;
            let retire = || -> io::Result<()> {
                let mut raw_layer = null_mut();
                let result = FwpmSubLayerGetByKey0(engine.0, &self.sublayer, &mut raw_layer);
                let _layer_memory = WfpResult(raw_layer.cast());
                let layer_is_present = result != FWP_E_SUBLAYER_NOT_FOUND as u32;
                if layer_is_present {
                    status(result, "FwpmSubLayerGetByKey0")?;
                    if raw_layer.is_null() || !has_marker(&(*raw_layer).providerData) {
                        return Err(io::Error::other(
                            "refusing to retire an unowned Legacy WFP sublayer",
                        ));
                    }
                }
                for (key, layer) in self.filters.iter().zip(LAYERS) {
                    let mut raw = null_mut();
                    let result = FwpmFilterGetByKey0(engine.0, key, &mut raw);
                    let _memory = WfpResult(raw.cast());
                    if result == FWP_E_FILTER_NOT_FOUND as u32 {
                        continue;
                    }
                    status(result, "FwpmFilterGetByKey0")?;
                    if raw.is_null() || !layer_is_present {
                        return Err(io::Error::other("unexpected retained Legacy WFP filter"));
                    }
                    let value = &*raw;
                    if !has_marker(&value.providerData)
                        || !same_key(&value.subLayerKey, &self.sublayer)
                        || !same_key(&value.layerKey, &layer)
                        || value.action.r#type != FWP_ACTION_BLOCK
                    {
                        return Err(io::Error::other(
                            "refusing to retire an unowned Legacy WFP filter",
                        ));
                    }
                    status(
                        FwpmFilterDeleteByKey0(engine.0, key),
                        "FwpmFilterDeleteByKey0",
                    )?;
                }
                if layer_is_present {
                    status(
                        FwpmSubLayerDeleteByKey0(engine.0, &self.sublayer),
                        "FwpmSubLayerDeleteByKey0",
                    )?;
                }
                status(FwpmTransactionCommit0(engine.0), "FwpmTransactionCommit0")
            };
            if let Err(error) = retire() {
                FwpmTransactionAbort0(engine.0);
                return Err(error);
            }
        }
        Ok(())
    }
}

struct WfpResult(*mut core::ffi::c_void);
impl Drop for WfpResult {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: non-null values are WFP-owned query allocations.
            unsafe {
                FwpmFreeMemory0(&mut self.0);
            }
        }
    }
}

unsafe fn has_marker(data: &FWP_BYTE_BLOB) -> bool {
    if data.size as usize != RETAINED_MARKER.len() || data.data.is_null() {
        return false;
    }
    // SAFETY: callers only pass a blob in a live, successful WFP query buffer.
    unsafe { std::slice::from_raw_parts(data.data, data.size as usize) == RETAINED_MARKER }
}

fn open_engine(dynamic: bool) -> io::Result<DirectFence> {
    let session = FWPM_SESSION0 {
        flags: if dynamic {
            FWPM_SESSION_FLAG_DYNAMIC
        } else {
            0
        },
        txnWaitTimeoutInMSec: 5000,
        ..Default::default()
    };
    let mut raw = null_mut();
    // SAFETY: initialized session and writable handle output.
    status(
        unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut raw) },
        "FwpmEngineOpen0",
    )?;
    if raw.is_null() {
        return Err(io::Error::other("WFP returned an empty session handle"));
    }
    Ok(DirectFence(raw))
}

impl DirectFence {
    /// Apply temporary filters to the trusted, already-provisioned dedicated account.
    pub(crate) fn apply(account_sid: &str) -> io::Result<Self> {
        install_block(account_sid, None)
    }
}

struct Descriptor(*mut core::ffi::c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn user_descriptor(sid: &str) -> io::Result<(Descriptor, FWP_BYTE_BLOB)> {
    let sddl = wide(OsStr::new(&format!(
        "D:(A;;0x{FWP_ACTRL_MATCH_FILTER:x};;;{sid})"
    )));
    let mut descriptor = null_mut();
    let mut length = 0;
    // SAFETY: SDDL is a Unicode NUL-terminated string; output is locally allocated.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((
        Descriptor(descriptor),
        FWP_BYTE_BLOB {
            size: length,
            data: descriptor.cast(),
        },
    ))
}

/// Install all four account-scoped blocks or none.
fn install_block(
    account_sid: &str,
    retained: Option<&RetainedFenceKeys>,
) -> io::Result<DirectFence> {
    if !account_sid.starts_with("S-1-5-21-")
        || account_sid.split('-').count() != 8
        || !account_sid
            .bytes()
            .all(|b| b == b'S' || b == b'-' || b.is_ascii_digit())
    {
        return Err(io::Error::other("requires an exact dedicated account SID"));
    }
    let (_descriptor, mut blob) = user_descriptor(account_sid)?;
    let mut condition = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_USER_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut blob },
        },
    };
    let mut name = wide(OsStr::new("HyperShell legacy direct-traffic fence"));
    let engine = open_engine(retained.is_none())?;
    let key = match retained {
        Some(keys) => keys.sublayer,
        None => new_key()?,
    };
    // SAFETY: Structures and their referenced descriptors are kept alive through
    // the synchronous calls. All changes are in one transaction.
    unsafe {
        status(FwpmTransactionBegin0(engine.0, 0), "FwpmTransactionBegin0")?;
        let mut install = || -> io::Result<()> {
            let mut sublayer = FWPM_SUBLAYER0 {
                subLayerKey: key,
                weight: u16::MAX,
                ..Default::default()
            };
            sublayer.displayData.name = name.as_mut_ptr();
            if retained.is_some() {
                sublayer.providerData = marker();
            }
            status(
                FwpmSubLayerAdd0(engine.0, &sublayer, null_mut()),
                "FwpmSubLayerAdd0",
            )?;
            for (index, layer) in LAYERS.iter().copied().enumerate() {
                let mut filter = FWPM_FILTER0 {
                    layerKey: layer,
                    subLayerKey: key,
                    numFilterConditions: 1,
                    filterCondition: &mut condition,
                    ..Default::default()
                };
                filter.displayData.name = name.as_mut_ptr();
                filter.weight = FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 0 },
                };
                filter.action.r#type = FWP_ACTION_BLOCK;
                if let Some(keys) = retained {
                    filter.filterKey = keys.filters[index];
                    filter.providerData = marker();
                }
                status(
                    FwpmFilterAdd0(engine.0, &filter, null_mut(), null_mut()),
                    "FwpmFilterAdd0",
                )?;
            }
            status(FwpmTransactionCommit0(engine.0), "FwpmTransactionCommit0")
        };
        if let Err(error) = install() {
            FwpmTransactionAbort0(engine.0);
            return Err(error);
        }
        Ok(engine)
    }
}

#[cfg(feature = "legacy-dev-trial")]
#[path = "legacy_service_ingress.rs"]
mod ingress;

#[cfg(feature = "legacy-dev-trial")]
pub(crate) use ingress::ServiceIngress;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_fence_keys_round_trip_and_reject_invalid_records() {
        let words = [0xf123456789ab_cdef_fedc_ba9876543210, 2, 3, 4, 5];
        let keys = RetainedFenceKeys::from_journal_words(words).unwrap();
        assert_eq!(keys.journal_words(), words);
        assert!(RetainedFenceKeys::from_journal_words([1, 2, 3, 4, 0]).is_err());
        assert!(RetainedFenceKeys::from_journal_words([1, 2, 3, 4, 1]).is_err());
    }
}
