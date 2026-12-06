//! Balance and activity of a Bitcoin or Ethereum address, from public
//! block explorers. Passive and keyless: the address is public ledger data.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct CryptoAddress;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "crypto_address",
        summary: "Balance, total received and transaction count of a Bitcoin or Ethereum address, from public block explorers (no key)",
        categories: ["Real World"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["BITCOIN_ADDRESS", "ETHEREUM_ADDRESS"],
        produced: ["BITCOIN_BALANCE", "ETHEREUM_BALANCE", "RAW_RIR_DATA"],
        options: [
            ("btc_base", "https://blockchain.info", "Bitcoin explorer base URL (blockchain.info API)"),
            ("eth_base", "https://eth.blockscout.com", "Ethereum explorer base URL (Blockscout API)"),
            ("max_addresses", "50", "Stop after this many addresses")
        ],
        source: "blockchain.info, Blockscout"
    }
});

/// An integer amount of the smallest unit as a decimal string of the coin,
/// without float rounding: `("123456789", 8)` is `1.23456789`.
pub fn units(raw: &str, decimals: usize) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let padded = format!("{raw:0>width$}", width = decimals + 1);
    let (whole, frac) = padded.split_at(padded.len() - decimals);
    let whole = whole.trim_start_matches('0');
    let frac = frac.trim_end_matches('0');
    let whole = if whole.is_empty() { "0" } else { whole };
    Some(if frac.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{frac}")
    })
}

/// (balance, total received, transactions) in satoshi from a blockchain.info
/// `balance` answer.
pub fn parse_btc(body: &str, addr: &str) -> Option<(u64, u64, u64)> {
    let v: Value = serde_json::from_str(body).ok()?;
    let a = v.get(addr)?;
    Some((
        a.get("final_balance")?.as_u64()?,
        a.get("total_received").and_then(Value::as_u64).unwrap_or(0),
        a.get("n_tx").and_then(Value::as_u64).unwrap_or(0),
    ))
}

/// Balance in wei from a Blockscout address answer.
pub fn parse_eth(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    v.get("coin_balance")?.as_str().map(str::to_string)
}

#[async_trait]
impl Module for CryptoAddress {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let addr = event.data.trim();
        if addr.is_empty()
            || !addr.bytes().all(|b| b.is_ascii_alphanumeric())
            || !ctx.first_in_capped("addr", addr, ctx.opt_usize("max_addresses", 50))
        {
            return Ok(());
        }
        if event.event_type == "BITCOIN_ADDRESS" {
            let base = ctx
                .opt("btc_base")
                .unwrap_or("https://blockchain.info")
                .trim_end_matches('/');
            let url = format!("{base}/balance?active={addr}");
            let Some(r) = crate::source_answer("blockchain.info", ctx.http.get(&url).await)? else {
                return Ok(());
            };
            let Some((bal, recv, n)) = parse_btc(&r.body, addr) else {
                anyhow::bail!("blockchain.info gave an answer without this address");
            };
            let fmt = |sat: u64| units(&sat.to_string(), 8).unwrap_or_default();
            ctx.emit(
                "BITCOIN_BALANCE",
                format!(
                    "{} BTC (received {} BTC in {n} transactions)",
                    fmt(bal),
                    fmt(recv)
                ),
                event,
            )
            .await;
            ctx.emit("RAW_RIR_DATA", r.body, event).await;
        } else {
            let base = ctx
                .opt("eth_base")
                .unwrap_or("https://eth.blockscout.com")
                .trim_end_matches('/');
            let url = format!("{base}/api/v2/addresses/{addr}");
            let Some(r) = crate::source_answer("Blockscout", ctx.http.get(&url).await)? else {
                return Ok(());
            };
            if let Some(eth) = parse_eth(&r.body).and_then(|w| units(&w, 18)) {
                ctx.emit("ETHEREUM_BALANCE", format!("{eth} ETH"), event)
                    .await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_units_exactly() {
        assert_eq!(units("123456789", 8).as_deref(), Some("1.23456789"));
        assert_eq!(units("0", 8).as_deref(), Some("0"));
        assert_eq!(units("5000", 8).as_deref(), Some("0.00005"));
        assert_eq!(units("100000000", 8).as_deref(), Some("1"));
        assert_eq!(
            units("4774557507143609233781", 18).as_deref(),
            Some("4774.557507143609233781")
        );
        assert_eq!(units("1e5", 8), None);
    }

    #[test]
    fn parses_answers() {
        let b = r#"{"1Boat":{"final_balance":0,"n_tx":1194,"total_received":289968105}}"#;
        assert_eq!(parse_btc(b, "1Boat"), Some((0, 289968105, 1194)));
        assert_eq!(parse_btc(b, "other"), None);
        assert_eq!(
            parse_eth(r#"{"coin_balance":"42","hash":"0x"}"#).as_deref(),
            Some("42")
        );
        assert_eq!(parse_eth(r#"{"message":"Not found"}"#), None);
    }
}
