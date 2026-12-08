//! Canonical binary wire codec for delegated Ed25519 [`LeaseChain`] tokens.
//!
//! Pure, bounded (`TIGER_STYLE`), allocation-safe decoding for transport in
//! `Authorization: DPoP <b64url>` or `Authorization: Bearer <b64url>` headers.

use std::collections::BTreeSet;

use thiserror::Error;

use crate::canonical::RouteKey;
use crate::lease::{
    CaveatBlock, LeaseChain, LeaseId, MAX_CHAIN_DEPTH, PublicKeyBytes, RootGrant, RouteScope,
    SignatureBytes,
};

const WIRE_MAGIC: &[u8; 4] = b"LCH1";
const MAX_ROUTES_PER_BLOCK: usize = 256;
const MAX_NEEDS_PER_BLOCK: usize = 64;
const MAX_STRING_BYTES: usize = 256;

/// Errors returned while decoding a binary [`LeaseChain`] payload.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireCodecError {
    #[error("invalid lease wire header")]
    BadMagic,
    #[error("unexpected end of lease wire payload")]
    Truncated,
    #[error("trailing bytes after lease wire payload")]
    TrailingBytes,
    #[error("invalid boolean flag {0}")]
    InvalidBool(u8),
    #[error("invalid route scope tag {0}")]
    InvalidRouteScopeTag(u8),
    #[error("invalid route key in lease payload")]
    InvalidRouteKey,
    #[error("invalid UTF-8 string in lease payload")]
    InvalidUtf8,
    #[error("lease payload exceeds bound ({0})")]
    BoundExceeded(&'static str),
}

/// Encodes a [`LeaseChain`] into its canonical binary wire representation.
#[must_use]
pub fn encode_lease_chain(chain: &LeaseChain) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + chain.caveats.len() * 160);
    out.extend_from_slice(WIRE_MAGIC);
    encode_root(&mut out, &chain.root);
    let count = u8::try_from(chain.caveats.len()).unwrap_or(u8::MAX);
    out.push(count);
    for caveat in chain.caveats.iter().take(usize::from(count)) {
        encode_caveat(&mut out, caveat);
    }
    out
}

/// Decodes a canonical binary wire representation back into a [`LeaseChain`].
pub fn decode_lease_chain(bytes: &[u8]) -> Result<LeaseChain, WireCodecError> {
    let mut cur = Cursor::new(bytes);
    let magic = cur.read_exact::<4>()?;
    if &magic != WIRE_MAGIC {
        return Err(WireCodecError::BadMagic);
    }
    let root = decode_root(&mut cur)?;
    let caveat_count = usize::from(cur.read_u8()?);
    if caveat_count > MAX_CHAIN_DEPTH {
        return Err(WireCodecError::BoundExceeded("caveat depth"));
    }
    let mut caveats = Vec::with_capacity(caveat_count);
    for _ in 0..caveat_count {
        caveats.push(decode_caveat(&mut cur)?);
    }
    if cur.remaining() != 0 {
        return Err(WireCodecError::TrailingBytes);
    }
    Ok(LeaseChain { root, caveats })
}

fn encode_root(out: &mut Vec<u8>, r: &RootGrant) {
    out.push(r.alg_id);
    out.extend_from_slice(&r.root_lease_id.0);
    out.extend_from_slice(&r.jti.0);
    out.extend_from_slice(&r.issuer_pk.0);
    out.extend_from_slice(&r.holder_pk.0);
    out.extend_from_slice(&r.expires_at_ms.to_le_bytes());
    encode_opt_u64(out, r.budget_micros);
    encode_route_scope(out, &r.routes);
    out.push(u8::from(r.read_only_only));
    encode_str_set(out, &r.needs);
    out.extend_from_slice(&r.signature.0);
}

fn decode_root(cur: &mut Cursor<'_>) -> Result<RootGrant, WireCodecError> {
    let alg_id = cur.read_u8()?;
    let root_lease_id = LeaseId(cur.read_exact::<16>()?);
    let jti = LeaseId(cur.read_exact::<16>()?);
    let issuer_pk = PublicKeyBytes(cur.read_exact::<32>()?);
    let holder_pk = PublicKeyBytes(cur.read_exact::<32>()?);
    let expires_at_ms = cur.read_u64()?;
    let budget_micros = decode_opt_u64(cur)?;
    let routes = decode_route_scope(cur)?;
    let read_only_only = cur.read_bool()?;
    let needs = decode_str_set(cur)?;
    let signature = SignatureBytes(cur.read_exact::<64>()?);
    Ok(RootGrant {
        alg_id,
        root_lease_id,
        jti,
        issuer_pk,
        holder_pk,
        expires_at_ms,
        budget_micros,
        routes,
        read_only_only,
        needs,
        signature,
    })
}

fn encode_caveat(out: &mut Vec<u8>, c: &CaveatBlock) {
    out.push(c.alg_id);
    out.extend_from_slice(&c.parent_jti.0);
    out.extend_from_slice(&c.jti.0);
    out.extend_from_slice(&c.next_holder_pk.0);
    out.extend_from_slice(&c.expires_at_ms.to_le_bytes());
    encode_opt_u64(out, c.budget_micros);
    encode_route_scope(out, &c.routes);
    out.push(u8::from(c.read_only_only));
    encode_str_set(out, &c.extra_needs);
    out.extend_from_slice(&c.signature.0);
}

fn decode_caveat(cur: &mut Cursor<'_>) -> Result<CaveatBlock, WireCodecError> {
    let alg_id = cur.read_u8()?;
    let parent_jti = LeaseId(cur.read_exact::<16>()?);
    let jti = LeaseId(cur.read_exact::<16>()?);
    let next_holder_pk = PublicKeyBytes(cur.read_exact::<32>()?);
    let expires_at_ms = cur.read_u64()?;
    let budget_micros = decode_opt_u64(cur)?;
    let routes = decode_route_scope(cur)?;
    let read_only_only = cur.read_bool()?;
    let extra_needs = decode_str_set(cur)?;
    let signature = SignatureBytes(cur.read_exact::<64>()?);
    Ok(CaveatBlock {
        alg_id,
        parent_jti,
        jti,
        next_holder_pk,
        expires_at_ms,
        budget_micros,
        routes,
        read_only_only,
        extra_needs,
        signature,
    })
}

fn encode_opt_u64(out: &mut Vec<u8>, val: Option<u64>) {
    match val {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn decode_opt_u64(cur: &mut Cursor<'_>) -> Result<Option<u64>, WireCodecError> {
    match cur.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(cur.read_u64()?)),
        other => Err(WireCodecError::InvalidBool(other)),
    }
}

fn encode_route_scope(out: &mut Vec<u8>, scope: &RouteScope) {
    match scope {
        RouteScope::All => out.push(0),
        RouteScope::Only(routes) => {
            out.push(1);
            let len = u16::try_from(routes.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&len.to_le_bytes());
            for route in routes.iter().take(usize::from(len)) {
                encode_str(out, route.as_str());
            }
        }
    }
}

fn decode_route_scope(cur: &mut Cursor<'_>) -> Result<RouteScope, WireCodecError> {
    match cur.read_u8()? {
        0 => Ok(RouteScope::All),
        1 => {
            let count = usize::from(cur.read_u16()?);
            if count > MAX_ROUTES_PER_BLOCK {
                return Err(WireCodecError::BoundExceeded("route scope size"));
            }
            let mut set = BTreeSet::new();
            for _ in 0..count {
                let s = decode_str(cur)?;
                let rk = RouteKey::parse(&s).map_err(|_| WireCodecError::InvalidRouteKey)?;
                set.insert(rk);
            }
            Ok(RouteScope::Only(set))
        }
        other => Err(WireCodecError::InvalidRouteScopeTag(other)),
    }
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    let len = u16::try_from(set.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    for item in set.iter().take(usize::from(len)) {
        encode_str(out, item);
    }
}

fn decode_str_set(cur: &mut Cursor<'_>) -> Result<BTreeSet<String>, WireCodecError> {
    let count = usize::from(cur.read_u16()?);
    if count > MAX_NEEDS_PER_BLOCK {
        return Err(WireCodecError::BoundExceeded("needs set size"));
    }
    let mut set = BTreeSet::new();
    for _ in 0..count {
        set.insert(decode_str(cur)?);
    }
    Ok(set)
}

fn encode_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    if let Some(prefix) = bytes.get(..usize::from(len)) {
        out.extend_from_slice(prefix);
    }
}

fn decode_str(cur: &mut Cursor<'_>) -> Result<String, WireCodecError> {
    let len = usize::from(cur.read_u16()?);
    if len > MAX_STRING_BYTES {
        return Err(WireCodecError::BoundExceeded("string length"));
    }
    let slice = cur.read_slice(len)?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| WireCodecError::InvalidUtf8)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], WireCodecError> {
        let end = self.pos.checked_add(len).ok_or(WireCodecError::Truncated)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(WireCodecError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], WireCodecError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, WireCodecError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, WireCodecError> {
        Ok(u16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_u64(&mut self) -> Result<u64, WireCodecError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_bool(&mut self) -> Result<bool, WireCodecError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(WireCodecError::InvalidBool(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::{CaveatSpec, RootGrantSpec};
    use ed25519_dalek::SigningKey;

    #[test]
    fn wire_codec_round_trip_with_caveats() {
        let issuer = SigningKey::from_bytes(&[1u8; 32]);
        let holder = SigningKey::from_bytes(&[2u8; 32]);
        let child = SigningKey::from_bytes(&[3u8; 32]);

        let root = RootGrant::mint(
            &issuer,
            RootGrantSpec {
                root_lease_id: LeaseId([10u8; 16]),
                jti: LeaseId([11u8; 16]),
                holder_pk: PublicKeyBytes(holder.verifying_key().to_bytes()),
                expires_at_ms: 99_000,
                budget_micros: Some(2_000_000),
                routes: RouteScope::All,
                read_only_only: false,
                needs: BTreeSet::from(["team_env".to_owned()]),
            },
        );
        let chain = LeaseChain::from_root(root)
            .attenuate(
                &holder,
                CaveatSpec {
                    jti: LeaseId([12u8; 16]),
                    next_holder_pk: PublicKeyBytes(child.verifying_key().to_bytes()),
                    expires_at_ms: 50_000,
                    budget_micros: Some(500_000),
                    routes: RouteScope::Only(BTreeSet::from([RouteKey::parse("openai").unwrap()])),
                    read_only_only: true,
                    extra_needs: BTreeSet::from(["ci_job".to_owned()]),
                },
            )
            .unwrap();

        let encoded = encode_lease_chain(&chain);
        let decoded = decode_lease_chain(&encoded).unwrap();
        assert_eq!(decoded, chain);

        // Trailing bytes rejected.
        let mut with_extra = encoded.clone();
        with_extra.push(0);
        assert_eq!(
            decode_lease_chain(&with_extra).unwrap_err(),
            WireCodecError::TrailingBytes
        );
    }
}
