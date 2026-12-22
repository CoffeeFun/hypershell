//! One dynamic inbound exception in the workspace's own WFP sublayer.
//! Neither the requested port nor the payload's stdout is authority.
use super::*;
use std::{net::Ipv4Addr, path::Path};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    },
};

const LOOPBACK: u32 = u32::from_be_bytes(Ipv4Addr::LOCALHOST.octets());

fn listener(rows: &[MIB_TCPROW_OWNER_PID], pid: u32) -> io::Result<u16> {
    let invalid = || io::Error::other("expected one unambiguous Legacy loopback listener");
    let mut owned = rows.iter().filter(|row| row.dwOwningPid == pid);
    let row = owned.next().ok_or_else(invalid)?;
    let port = u16::from_be(row.dwLocalPort as u16);
    if pid == 0
        || port == 0
        || owned.next().is_some()
        || u32::from_be(row.dwLocalAddr) != LOOPBACK
        || rows.iter().any(|other| {
            other.dwOwningPid != pid
                && other.dwLocalPort as u16 == row.dwLocalPort as u16
                && matches!(u32::from_be(other.dwLocalAddr), 0 | LOOPBACK)
        })
    {
        return Err(invalid());
    }
    Ok(port)
}

fn service_port(pid: u32) -> io::Result<u16> {
    // MIB_TCPTABLE_OWNER_PID has a DWORD count followed by DWORD-aligned rows.
    let mut buffer = vec![0u32; 1024];
    for _ in 0..4 {
        let mut size = (buffer.len() * 4) as u32;
        // SAFETY: the buffer is aligned and writable for `size` bytes.
        let code = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                2, /* AF_INET */
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if code == ERROR_INSUFFICIENT_BUFFER && size <= 4 * 1024 * 1024 {
            buffer.resize((size as usize).div_ceil(4), 0);
            continue;
        }
        status(code, "GetExtendedTcpTable")?;
        let count = buffer[0] as usize;
        if count > (buffer.len() - 1) * 4 / size_of::<MIB_TCPROW_OWNER_PID>() {
            return Err(io::Error::other("invalid Legacy TCP listener table"));
        }
        // SAFETY: the verified row count fits the initialized DWORD storage.
        let rows = unsafe { std::slice::from_raw_parts(buffer[1..].as_ptr().cast(), count) };
        return listener(rows, pid);
    }
    Err(io::Error::other(
        "Legacy listener table changed during startup",
    ))
}

pub(crate) struct ServiceIngress(GUID);

impl RetainedFenceKeys {
    pub(crate) fn service_ingress(&self) -> ServiceIngress {
        ServiceIngress(self.sublayer)
    }
}

impl ServiceIngress {
    pub(crate) fn open(&self, pid: u32, image: &Path, logon: &str) -> io::Result<DirectFence> {
        // The broker derived this SID from this job's fresh TokenLogonSid.
        let parts = logon
            .strip_prefix("S-1-5-5-")
            .and_then(|id| id.split_once('-'));
        if !parts.is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()) {
            return Err(io::Error::other("invalid Legacy job logon SID"));
        }
        let port = service_port(pid)?;
        let (_descriptor, mut user) = user_descriptor(logon)?;
        let mut app = null_mut();
        // SAFETY: registered image stays pinned through job reap. WFP owns the result.
        status(
            unsafe { FwpmGetAppIdFromFileName0(wide(image.as_os_str()).as_ptr(), &mut app) },
            "FwpmGetAppIdFromFileName0",
        )?;
        let _app = WfpResult(app.cast());
        if app.is_null() {
            return Err(io::Error::other("missing Legacy service application ID"));
        }
        let eq = |field, kind, value| FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: kind,
                Anonymous: value,
            },
        };
        type Value = FWP_CONDITION_VALUE0_0;
        let mut conditions = [
            eq(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                Value { byteBlob: app },
            ),
            eq(
                FWPM_CONDITION_ALE_USER_ID,
                FWP_SECURITY_DESCRIPTOR_TYPE,
                Value { sd: &mut user },
            ),
            eq(
                FWPM_CONDITION_IP_LOCAL_ADDRESS,
                FWP_UINT32,
                Value { uint32: LOOPBACK },
            ),
            eq(
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_UINT16,
                Value { uint16: port },
            ),
            eq(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                Value {
                    uint8: 6, /* TCP */
                },
            ),
            eq(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                Value { uint32: LOOPBACK },
            ),
        ];
        let mut name = wide(OsStr::new("HyperShell Legacy service loopback"));
        let mut filter = FWPM_FILTER0 {
            layerKey: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            subLayerKey: self.0,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 15 },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        filter.displayData.name = name.as_mut_ptr();
        // A soft permit does not override independent host firewall policies.
        filter.action.r#type = FWP_ACTION_PERMIT;
        let session = open_engine(true)?;
        // SAFETY: the filter and all condition storage live through the synchronous call.
        status(
            unsafe { FwpmFilterAdd0(session.0, &filter, null_mut(), null_mut()) },
            "Legacy service receive filter",
        )?;
        if service_port(pid)? != port {
            return Err(io::Error::other("Legacy service listener changed"));
        }
        Ok(session)
    }

    pub(crate) fn open_egress(
        &self,
        image: &Path,
        logon: &str,
        endpoints: &[crate::legacy_service_config::ModelEndpoint],
    ) -> io::Result<Option<DirectFence>> {
        if endpoints.is_empty() {
            return Ok(None);
        }
        let parts = logon
            .strip_prefix("S-1-5-5-")
            .and_then(|id| id.split_once('-'));
        if !parts.is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()) {
            return Err(io::Error::other("invalid Legacy job logon SID"));
        }
        let (_descriptor, mut user) = user_descriptor(logon)?;
        let mut app = null_mut();
        status(
            unsafe { FwpmGetAppIdFromFileName0(wide(image.as_os_str()).as_ptr(), &mut app) },
            "FwpmGetAppIdFromFileName0",
        )?;
        let _app = WfpResult(app.cast());
        if app.is_null() {
            return Err(io::Error::other("missing Legacy service application ID"));
        }
        let session = open_engine(true)?;
        for endpoint in endpoints {
            let eq = |field, kind, value| FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: kind,
                    Anonymous: value,
                },
            };
            type Value = FWP_CONDITION_VALUE0_0;
            let mut conditions = [
                eq(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_BYTE_BLOB_TYPE,
                    Value { byteBlob: app },
                ),
                eq(
                    FWPM_CONDITION_ALE_USER_ID,
                    FWP_SECURITY_DESCRIPTOR_TYPE,
                    Value { sd: &mut user },
                ),
                eq(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, Value { uint8: 6 }),
                eq(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_UINT32,
                    Value {
                        uint32: endpoint.address,
                    },
                ),
                eq(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_UINT16,
                    Value {
                        uint16: endpoint.port,
                    },
                ),
            ];
            let mut name = wide(OsStr::new("HyperShell Legacy model egress"));
            let mut filter = FWPM_FILTER0 {
                layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                subLayerKey: self.0,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 },
                },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                ..Default::default()
            };
            filter.displayData.name = name.as_mut_ptr();
            filter.action.r#type = FWP_ACTION_PERMIT;
            status(
                unsafe { FwpmFilterAdd0(session.0, &filter, null_mut(), null_mut()) },
                "Legacy model connect filter",
            )?;
        }
        Ok(Some(session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_exact_listener_of_the_started_process_is_eligible() {
        let row = MIB_TCPROW_OWNER_PID {
            dwOwningPid: 20,
            dwLocalAddr: LOOPBACK.to_be(),
            dwLocalPort: 51459u16.to_be().into(),
            ..Default::default()
        };
        assert_eq!(listener(&[row], 20).unwrap(), 51459);
        assert!(listener(&[row], 21).is_err());
        assert!(listener(&[row, row], 20).is_err());
        assert!(listener(
            &[MIB_TCPROW_OWNER_PID {
                dwLocalAddr: 0,
                ..row
            }],
            20
        )
        .is_err());
        assert!(listener(
            &[
                row,
                MIB_TCPROW_OWNER_PID {
                    dwOwningPid: 21,
                    ..row
                }
            ],
            20
        )
        .is_err());
    }
}
