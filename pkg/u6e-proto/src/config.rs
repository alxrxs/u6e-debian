//! A Wi-Fi configuration's identity and authority: the hash it is known by,
//! and the controller's Ed25519 signature over it, made with its
//! configuration key (not the key of its TLS link), which the AP checks
//! against the public half its image pins. The sequence number is the
//! signing time in milliseconds: the AP takes one past both the last it
//! applied and its image's build time ([`replayed`]), and before its signed
//! `not_after`, [`VALIDITY_MS`] later ([`expired`]), while its clock is
//! synchronized.

use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};

use crate::PROTOCOL;
use crate::msg::{RadioConfig, SignedConfig};

/// Sets what is signed here apart from anything else a key could sign.
const CONTEXT: &str = "u6e wifi config";

/// Never seen: strings, numbers and lists of them always encode, and a Vec
/// always has room. A default instead would be one hash, and one signature,
/// for every configuration.
const ENCODES: &str = "a configuration encodes";

/// How long a signed configuration may apply: every one the controller signs
/// is sent at once (a live apply or a re-push), so one held back longer is a
/// replay.
pub const VALIDITY_MS: u64 = 10 * 60 * 1000;

/// How long a radio may check its channel for radar (CAC) before it comes
/// up: ten minutes on the weather radar channels, a minute elsewhere.
pub const CAC_MAX: Duration = Duration::from_secs(11 * 60);
/// How long `systemctl` may take to restart u6e-wifi: systemd's own limit on
/// its stop, and its unit's on its start (prep-rootfs.sh).
const RESTART_MAX: Duration = Duration::from_secs(90 + 180);
/// How long an install may take: a restart, and one more to put the
/// previous configuration back. The AP's agent waits this long for its
/// helper, whose unit (RuntimeMaxSec) gives it longer, and the controller
/// longer still for the agent.
pub const INSTALL_MAX: Duration = RESTART_MAX.saturating_add(CAC_MAX).saturating_mul(2);

/// The hash a configuration is known by: SHA-256 of the postcard encoding of
/// its radios, in order.
pub fn config_sha256(radios: &[RadioConfig]) -> [u8; 32] {
    let bytes = postcard::to_stdvec(radios).expect(ENCODES);
    let mut h = [0; 32];
    h.copy_from_slice(digest(&SHA256, &bytes).as_ref());
    h
}

/// The bytes signed: [`CONTEXT`], the protocol, the AP, the
/// sequence number, the end of validity and the hash, postcard-encoded.
pub fn payload(protocol: u16, ap: &str, seq: u64, not_after: u64, sha256: &[u8; 32]) -> Vec<u8> {
    postcard::to_stdvec(&(CONTEXT, protocol, ap, seq, not_after, sha256)).expect(ENCODES)
}

/// `radios`, the configuration of `ap` signed with `key` at `seq` (the
/// signing time in milliseconds), valid for [`VALIDITY_MS`].
pub fn sign(key: &Ed25519KeyPair, ap: &str, seq: u64, radios: Vec<RadioConfig>) -> SignedConfig {
    let sha256 = config_sha256(&radios);
    let not_after = seq + VALIDITY_MS;
    let signature = key
        .sign(&payload(PROTOCOL, ap, seq, not_after, &sha256))
        .as_ref()
        .to_vec();
    SignedConfig {
        ap: ap.to_owned(),
        seq,
        not_after,
        sha256,
        radios,
        signature,
    }
}

/// Checks that `c` is a configuration for `ap`, whole, signed by the
/// configuration key whose public half is `signer`; the error says what it
/// is not.
pub fn verify(signer: &[u8; 32], ap: &str, c: &SignedConfig) -> Result<(), String> {
    if c.ap != ap {
        return Err(format!("for another AP ({:.64})", c.ap));
    }
    if config_sha256(&c.radios) != c.sha256 {
        return Err("the configuration does not match its SHA-256".into());
    }
    UnparsedPublicKey::new(&ED25519, signer)
        .verify(
            &payload(PROTOCOL, &c.ap, c.seq, c.not_after, &c.sha256),
            &c.signature,
        )
        .map_err(|_| "not signed by the configuration key".into())
}

/// Why sequence number `seq` may not apply when `last` (named `what`) was
/// the last one and `floor` the image's build time (`Hello::built_ms`,
/// `None` when the image does not say): a replay unless past both. A reboot
/// forgets the last one applied, not the image's build time, so no
/// configuration signed before the image was built ever applies on it.
pub fn replayed(seq: u64, last: u64, what: &str, floor: Option<u64>) -> Option<String> {
    let Some(floor) = floor else {
        let why = "the image does not say when it was built, so no configuration applies";
        return Some(why.into());
    };
    let (bound, what) = if last >= floor {
        (last, what)
    } else {
        (floor, "this image's build time")
    };
    (seq <= bound).then(|| format!("replayed: sequence {seq} is not past {bound}, {what}"))
}

/// Why `c` may not apply at `now` (milliseconds since the Unix epoch, `None`
/// while the clock is not synchronized): past its `not_after`, or no clock
/// to tell.
pub fn expired(c: &SignedConfig, now: Option<u64>) -> Option<String> {
    let Some(now) = now else {
        return Some("the clock is not synchronized, so no configuration applies".into());
    };
    (now > c.not_after).then(|| format!("expired: valid until {}, now {now}", c.not_after))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::KeyPair;

    use crate::msg::Band;

    /// Throwaway test keys: the signer's, and another.
    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn public(k: &Ed25519KeyPair) -> [u8; 32] {
        k.public_key().as_ref().try_into().unwrap()
    }

    fn radios() -> Vec<RadioConfig> {
        vec![RadioConfig {
            radio: Band::B5,
            text: "interface=wlan5\n".into(),
            txpower_dbm: 23,
        }]
    }

    #[test]
    fn a_configuration_signed_for_this_ap_passes() {
        let signer = key(1);
        let c = sign(&signer, "ap1", 7, radios());
        assert_eq!(c.signature.len(), 64);
        assert_eq!(verify(&public(&signer), "ap1", &c), Ok(()));
    }

    /// Whatever is changed after signing, or signed by another key, fails.
    #[test]
    fn a_forged_or_altered_configuration_fails() {
        let signer = key(1);
        let pk = public(&signer);
        let good = sign(&signer, "ap1", 7, radios());
        let fails = |c: &SignedConfig| verify(&pk, "ap1", c).unwrap_err();

        assert_eq!(
            fails(&sign(&key(2), "ap1", 7, radios())),
            "not signed by the configuration key"
        );
        assert_eq!(
            fails(&SignedConfig {
                signature: Vec::new(),
                ..good.clone()
            }),
            "not signed by the configuration key"
        );
        assert_eq!(
            fails(&SignedConfig {
                seq: 8,
                ..good.clone()
            }),
            "not signed by the configuration key"
        );
        // Its validity stretched.
        assert_eq!(
            fails(&SignedConfig {
                not_after: good.not_after + 1,
                ..good.clone()
            }),
            "not signed by the configuration key"
        );
        let mut text = good.clone();
        text.radios[0].text.push('#');
        assert_eq!(fails(&text), "the configuration does not match its SHA-256");
        let mut power = good.clone();
        power.radios[0].txpower_dbm = 30;
        assert_eq!(
            fails(&power),
            "the configuration does not match its SHA-256"
        );
        let mut rehashed = power.clone();
        rehashed.sha256 = config_sha256(&rehashed.radios);
        assert_eq!(fails(&rehashed), "not signed by the configuration key");
        // Another AP's configuration, its name changed or not.
        let other = sign(&signer, "ap2", 7, radios());
        assert_eq!(fails(&other), "for another AP (ap2)");
        assert_eq!(
            fails(&SignedConfig {
                ap: "ap1".into(),
                ..other
            }),
            "not signed by the configuration key"
        );
    }

    /// The signed bytes cover the protocol: a configuration signed for
    /// another protocol's agents is not one for this.
    #[test]
    fn the_payload_binds_the_protocol() {
        let h = [9; 32];
        assert_ne!(
            payload(PROTOCOL, "ap1", 1, 2, &h),
            payload(PROTOCOL + 1, "ap1", 1, 2, &h)
        );
        let signer = key(1);
        let mut c = sign(&signer, "ap1", 1, radios());
        c.signature = signer
            .sign(&payload(PROTOCOL + 1, "ap1", 1, c.not_after, &c.sha256))
            .as_ref()
            .to_vec();
        assert!(verify(&public(&signer), "ap1", &c).is_err());
    }

    #[test]
    fn past_the_last_and_the_images_build_time() {
        let last = "the last installed";
        assert_eq!(replayed(11, 10, last, Some(5)), None);
        assert_eq!(
            replayed(10, 10, last, Some(5)).as_deref(),
            Some("replayed: sequence 10 is not past 10, the last installed")
        );
        assert_eq!(
            replayed(8, 0, last, Some(9)).as_deref(),
            Some("replayed: sequence 8 is not past 9, this image's build time")
        );
        assert_eq!(replayed(1, 0, last, Some(0)), None);
        // An image that does not say takes none, not every one.
        assert!(replayed(11, 10, last, None).is_some());
    }

    /// A configuration applies until its `not_after`, and only by a clock
    /// that is synchronized.
    #[test]
    fn valid_for_ten_minutes_by_a_synchronized_clock() {
        let c = sign(&key(1), "ap1", 1_000, radios());
        assert_eq!(c.not_after, 1_000 + VALIDITY_MS);
        assert_eq!(expired(&c, Some(1_000)), None);
        assert_eq!(expired(&c, Some(c.not_after)), None);
        assert_eq!(
            expired(&c, Some(c.not_after + 1)).as_deref(),
            Some("expired: valid until 601000, now 601001")
        );
        assert_eq!(
            expired(&c, None).as_deref(),
            Some("the clock is not synchronized, so no configuration applies")
        );
    }

    #[test]
    fn the_text_stays_out_of_debug() {
        let shown = format!("{:?}", radios()[0]);
        assert!(!shown.contains("interface"), "{shown}");
        assert!(shown.contains("<16 bytes>"));
    }
}
