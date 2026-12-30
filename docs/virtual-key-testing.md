# Virtual FIDO2 key testing

`tools/virtual_fido.py` is a test-only virtual CTAP2 authenticator. It is not
installed by the package and is not part of the production trust boundary. It
lets you exercise the real `python-fido2`, `libfido2`, `systemd-cryptenroll`, and
`admind` code paths without a physical key.

What it implements:

- CTAPHID framing over 64-byte HID reports: INIT, PING, CBOR, ERROR.
- CTAP2 `getInfo`, `makeCredential` (discoverable ES256 credentials),
  `getAssertion` (allow list, resident credentials, signature counters).
- `hmac-secret` extension, including CTAP PIN protocol 1 key agreement
  (`clientPIN getKeyAgreement`), encrypted salts/outputs, and `pinUvAuthParam`
  verification -- required by `systemd-cryptenroll`/libfido2 for LUKS.
- Touch policy `--touch approve|deny|timeout`. `approve` auto-confirms presence:
  it validates protocol and policy paths, not a physical touch sensor.
- Optional `/dev/uhid` backend that presents the authenticator to the guest as a
  real `/dev/hidraw*` FIDO HID device.

## Validated in a Fedora 45 Cloud VM (2026-12-30)

Run as root inside a KVM Fedora 45 Cloud guest with `python3-fido2` 2.2.1,
libfido2 1.17.0, systemd 262, SELinux enforcing, and `--touch approve`:

- `CtapHidDevice.list_devices()` found the uhid key as `/dev/hidraw0`
  (`ID_FIDO_TOKEN=1`, `uaccess`/`security-device` tags) and the real
  `admind.fido2_backend.Fido2Authenticator` enrolled a credential, produced an
  assertion, and `admind.protocol.verify_assertion` verified it.
- `admind-keys enroll --no-prompt` enrolled a broker credential through uhid.
- `systemd-cryptenroll --fido2-device=auto --fido2-with-user-presence=yes
  --fido2-with-user-verification=no` enrolled a real `systemd-fido2` LUKS2 token;
  `--recovery-key` enrolled `systemd-recovery`; `cryptsetup luksDump
  --dump-json-metadata` confirmed tokens with `"keyslots": [...]` (matching
  `admind.doctor.token_keyslots` and `FedoraAdapter.luks_slots/luks_tokens`).
- `FedoraAdapter.luks_enroll_recovery`, `verify_recovery_key`,
  `luks_enroll_fido2` and `luks_wipe_slot` worked on the loopback LUKS image using
  temporary `--unlock-key-file` arguments.
- `systemd-cryptsetup attach ... fido2-device=auto,headless=true` unlocked the
  LUKS2 volume using the virtual key's `hmac-secret` assertion.
- `admind.broker` + `admind.client` ran end-to-end as root with the uhid key:
  exact command shown, auto-touched, `/usr/bin/id -u` returned 0, shell exit code 7
  propagated, and audit records written.
- `admind-provision plan --user fedora` correctly refused the non-LUKS cloud root.

Not covered by that run: full `admind-provision apply` (the cloud root is not
LUKS2), SELinux context drift on installed paths, and boot-time initramfs unlock.
A free-text existing LUKS passphrase must be supplied to `admind-provision apply`
and to mutating `admind-luks`/`admind-recover` commands (`--unlock-key-file` or the
TTY prompt); on the loopback image the key file was used as the existing unlock
secret.

## Reproducible CI and virtual-authenticator results

The GitHub Actions workflow `.github/workflows/test.yml` installs `fido2` into a
temporary directory and runs the dependency-free suite plus the in-process virtual-key
integration tests. Results for the release-candidate baseline:

| Field | Result |
| --- | --- |
| Candidate commit | `ac01b99bb57f796b437aeed6a28ff9ab482dba21` |
| Workflow run | <https://github.com/Mtolson415/admin/actions/runs/52699953468> |
| Date | 2026-12-30 |
| Command | `PYTHONPATH="$RUNNER_TEMP/pylibs" python3 -B -m unittest discover -s tests -v` |
| Unit/integration total | 186 executed, 0 skipped, 0 failed (`Ran 186 tests in 17.113s`, `OK`) |
| In-process virtual-key tests | `tests/test_virtual_fido.py` and `tests/test_virtual_fido_fido2.py` executed; all 3 tests in `test_virtual_fido_fido2.py` passed with the real `python-fido2` backend |

Virtual-authenticator results are software results, separate from the physical-key
hardware gates in `SECURITY.md`. Running the suite locally without `fido2` importable
skips the 3 tests in `tests/test_virtual_fido_fido2.py`; that skips the integration
check and leaves the real-`python-fido2` virtual-key result unverified. Install
`python3-fido2` (or use the CI command above) before recording a virtual-key result.
The Fedora 45 Cloud VM uhid results in the previous section are a separate manual VM
tier and do not replace physical-key or boot-time checks.

## Tier 1: real python-fido2 in-process (no root)

`tests/test_virtual_fido_fido2.py` feeds the virtual key's HID frames into real
`fido2.hid.CtapHidDevice`/`fido2.ctap2.Ctap2` through a fake `CtapHidConnection`,
then drives `admind.fido2_backend.Fido2Authenticator.enroll()` and
`.authenticate()`, and verifies the assertion with `admind.protocol`. It is skipped
when `fido2` is not importable. To run it with a wheel or Fedora's
`python3-fido2`:

```sh
python3 -B -m unittest tests.test_virtual_fido tests.test_virtual_fido_fido2 -v
```

CI installs `fido2` into a temporary directory so this path runs there too.
This catches real CTAPHID/CBOR/COSE/authData incompatibilities (for example the
CTAPHID CBOR status byte and COSE key conversion) without any hardware.

## Tier 2: `/dev/uhid` virtual key inside a Fedora VM

`/dev/uhid` is usually root-only and exists only after the guest kernel boots.
Inside a disposable Fedora VM with a shared checkout (`virtfs`/9p or copied files)
and `python3-fido2` installed:

```sh
# Terminal 1 (root): start one or more independent virtual keys.
sudo python3 tools/virtual_fido.py uhid \
  --credentials /var/tmp/admind-key1.json --serial key1

# Verify the real kernel HID stack sees it.
python3 - <<'PY'
from fido2.hid import CtapHidDevice
for dev in CtapHidDevice.list_devices():
    print(dev.descriptor.path, dev.product_name)
PY
```

The device is now available to libfido2 as a normal touch-only key. Useful
real-code checks in the guest:

```sh
# admind client + broker (touch auto-approved by the virtual key):
admin /usr/bin/id -u

# Real systemd-cryptenroll and LUKS2 token metadata on a loopback image:
truncate -s 256M /var/tmp/admind-luks.img
head -c 64 /dev/urandom | base64 > /var/tmp/luks-pass.txt
cryptsetup luksFormat --type luks2 --batch-mode --key-file /var/tmp/luks-pass.txt /var/tmp/admind-luks.img
systemd-cryptenroll --unlock-key-file=/var/tmp/luks-pass.txt --fido2-device=auto \
  --fido2-with-user-presence=yes --fido2-with-user-verification=no /var/tmp/admind-luks.img
systemd-cryptenroll --unlock-key-file=/var/tmp/luks-pass.txt --recovery-key /var/tmp/admind-luks.img
cryptsetup luksDump --dump-json-metadata /var/tmp/admind-luks.img
cryptsetup open --test-passphrase --key-file /var/tmp/luks-pass.txt /var/tmp/admind-luks.img
cryptsetup open --test-passphrase --key-file - /var/tmp/admind-luks.img   # touch, empty passphrase fails
```

Stop the virtual key (Ctrl-C) to simulate unplugging it, or start a second key
with `--credentials` pointing at another file and `--touch deny` to exercise
missing/denied touches. Two keys with separate credential files model the
two-key provisioning flow.

The same VM can run `admind-provision plan` and the post-boot parts of `apply`
/`admind-doctor` provided its root filesystem is LUKS2 (an ordinary Fedora cloud
image is not). For provisioning on a cloud image, use a LUKS2 loopback device
for the cryptenroll/LUKS checks and keep the full `apply` run for the release
checklist.

## Tier 3: boot-time unlock needs USB-level emulation

The initramfs runs before any guest userspace, so an in-guest `uhid` helper cannot
provide a key at the LUKS boot prompt. Testing boot-time touch unlock with a
virtual key requires the key to be a USB device at the hypervisor/firmware level:

- Linux `dummy_hcd`/`usbip-vudc` (or raw-gadget) exporting a userspace CTAP2 HID
  gadget over USB/IP, attached to the VM with QEMU `usb-host`/USB passthrough; or
- a second small Linux machine/Raspberry Pi as a USB gadget running an equivalent
  CTAP2 implementation.

That device would be visible to OVMF and the initramfs exactly like a physical
key, allowing no-key fallback and two-key boot tests. This tier is not included
in the repo and is still required before 0.2.0 sign-off, together with physical
key firmware, touch-sensor, firmware-password and boot-order checks.

## QEMU starting point

On a host with KVM, OVMF Secure Boot firmware, and a Fedora disk image (paths vary
by distribution):

```sh
cp /usr/share/edk2/ovmf/OVMF_VARS.secboot.fd /var/tmp/OVMF_VARS.admind.fd
qemu-system-x86_64 -enable-kvm -m 4096 -smp 2 -machine q35,smm=on \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd \
  -drive if=pflash,format=raw,file=/var/tmp/OVMF_VARS.admind.fd \
  -drive file=/var/tmp/fedora.qcow2,if=virtio \
  -virtfs local,path="$PWD",mount_tag=hostshare,security_model=none \
  -nographic
```

Mount the shared checkout inside the guest, install `python3-fido2`, and run the
Tier 2 commands. Remember that `--touch approve` auto-approves; always include
deny/timeout and unplug runs so the presence checks are actually exercised.
