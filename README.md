# Mercusys MR80X v2.20 TDDPv2 unauthenticated command injection

- Reported: 2026-12-22
- Public disclosure: 2026-12-29
- CVE: pending
- Severity: High (CVSS 4.0 7.7, AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N)

## Affected

- MERCUSYS MR80X v2.20, firmware 1.3.2 Build 20260127 rel.69349
- Shared image also supports MR3000X v2, MR70X v2 and MR1800X v2
- Component: /usr/bin/tddp (TDDPv2 service, UDP 1040)
- Firmware BIN SHA-256: a5c8bfe4d8762f82fd578772a5e3147f6037efeff0c2170015d6c7720571e040

## Summary

On factory-default configuration (administrator password not set), tddp derives the TDDPv2 DES key from MD5(username || password). The username is `admin` and the empty password is replaced with `admin`, giving the fixed key `MD5("adminadmin")[0:8] = f6fdffe48c908deb`.

An unauthenticated attacker on the same LAN can forge TDDPv2 packets with this key. The `setProductVer` (subtype 0x54) and `setProductName` (subtype 0x52) handlers pass a 64-byte payload into a shell `sed` command and only reject backtick, pipe, ampersand and semicolon. A payload such as `'$(id > /tmp/tddp_pwned)'` executes arbitrary commands as root.

Precondition: the device must still be in factory-default configuration. After an administrator password `P` is set, the key becomes `MD5("admin" || P)[0:8]`.

## Details

- TDDPv2 packet: 0x1c-byte header; byte 0 = 0x02, byte 1 = 0x03 (special command), bytes 4-7 = BE32 payload length, byte 10 = subtype, bytes 12-27 = MD5(header with MD5 field zeroed || plaintext payload); payload at offset 0x1c is single DES-ECB encrypted with the key.
- Generated command for `setProductVer`: `... sed -i 's/product_ver:.*/product_ver:%s/g' /tmp/cc-tmp ... || echo "product_ver:%s" >> /tmp/cc-tmp`
- Payload for `setProductVer`: `'$(id > /tmp/tddp_pwned)'` padded to 64 bytes. Same for `setProductName` with `product_name`.
- Handler reply status byte 0 = success.
- Additional defect: a 64-byte payload makes `vsprintf` write 276 bytes (`setProductVer`) or 280 bytes (`setProductName`) into a 256-byte stack buffer in the command builder. Saved frame pointer and return address are overwritten, and tddp crashes with SIGSEGV (exit status 139). The overflow bytes come from the fixed command suffix, so this is a crash/DoS and stack corruption primitive, not demonstrated controlled code execution.

## PoC

Verified in emulation against the unmodified vendor tddp binary and the extracted official rootfs (`qemu-arm`); no physical device was used.

The PoC script is included as [`poc.py`](poc.py). It sends the `setProductVer` packet by default; pass `52` as the optional subtype argument for `setProductName`.

```
$ python3 poc.py 192.168.1.1 1040 "id > /tmp/tddp_pwned"
02030200000000000000540045be346af567dbd6d4cf6b4f34fdf21e
```

Status byte 0 in the reply indicates success and `/tmp/tddp_pwned` contains:

```
uid=0(root) gid=0(root) groups=0(root),65534(nogroup)
```

## Impact

Root command execution on a factory-default device from the LAN; full device compromise (configuration, credentials, Wi-Fi PSK, traffic, firmware). TDDP also exposes configuration and test-mode handlers.

## Remediation

- Immediate mitigation: set an administrator password to leave factory-default configuration; this changes the TDDPv2 key and blocks the unauthenticated attack.
- Derive the TDDPv2 key from a per-device random secret provisioned at manufacture; disable TDDP after setup or gate it behind an authenticated enable.
- Do not interpolate handler input into shell commands; write the nvram file directly or enforce an allowlist such as `[A-Za-z0-9._-]`.
- Replace the unbounded `vsprintf` with `snprintf`.
- Remove factory/test handlers from production firmware.

## Timeline

- 2026-12-22: reported to security@mercusys.com
- 2026-12-29: public disclosure (CVE pending)

## References

- Firmware download: https://static.mercusys.com/software/MR80X_V2.20_1.3.2_Build_2026012720260831091501.zip
