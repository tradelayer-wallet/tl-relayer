mod common;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_2};
use bitcoin::blockdata::script::Builder;
use bitcoin::sighash::{EcdsaSighashType, TapSighashType};
use bitcoin::transaction::Version;
use bitcoin::{Amount as BAmount, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use common::*;
use serde_json::json;
use std::collections::BTreeMap;
use tl_relayer_core::address::{decode_address, hex};
use tl_relayer_core::attestation::*;
use tl_relayer_core::auth::{AuthContext, Capability};
use tl_relayer_core::fakes::{
    FakeEncoder, FakeExternal, FakeIpIntel, FakeOracle, FakeTransport, ManualClock, MemoryStore,
};
use tl_relayer_core::network::Network;
use tl_relayer_core::persist;
use tl_relayer_core::ports::OracleOutput;
use tl_relayer_core::registry::{
    Account, Limits, MethodSnapshot, Policy, RegisterOpts, ScanState, SnapshotInput, TokenBalance,
};
use tl_relayer_core::rpc::{Gateway, NoHooks, Router, MAX_PARAMS_BYTES};
use tl_relayer_core::service::{BuildTxRequest, CommitRef, TradeTxRequest};
use tl_relayer_core::sochain::{fetch_external_snapshot, ExternalLimits};
use tl_relayer_core::tx::{
    audit_psbt, build_unsigned, AuditRules, BuildPlan, FeeMode, FeePolicy, MAX_INPUTS,
};
use tl_relayer_core::{Amount, Error};

fn acct(n: u8) -> Account {
    Account {
        address: p2wpkh(NET, &key(n)),
        pubkey: pk_hex(&key(n)),
    }
}

fn alice() -> AuthContext {
    user("alice")
}

fn bob() -> AuthContext {
    user("bob")
}

fn provider() -> AuthContext {
    ctx("provider", &[Capability::WriteSnapshot])
}

#[test]
fn audit_psbt_rejects_non_all_sighash_types() {
    let from = dec(&p2wpkh(NET, &key(1)));
    let to = dec(&p2wpkh(NET, &key(2)));
    let t = build_unsigned(&BuildPlan {
        from: &from,
        to: &to,
        amount: Amount::from_sat(400_000),
        required: vec![],
        candidates: vec![utxo_for(&from, 1, 0, 1_000_000)],
        payload: None,
        fee: FeePolicy::default(),
        fee_mode: FeeMode::SubtractFromAmount,
    })
    .unwrap();
    let rules = AuditRules {
        wallet_script: &from.script,
        allowed_recipients: std::slice::from_ref(&to.script),
        max_fee_sat: 5_000,
    };

    // Explicit SIGHASH_ALL is accepted on P2WPKH.
    let mut ok_psbt = t.psbt.clone();
    ok_psbt.inputs[0].sighash_type = Some(EcdsaSighashType::All.into());
    assert!(audit_psbt(&ok_psbt.serialize(), &rules).is_ok());

    // Any non-ALL sighash (NONE, SINGLE, ANYONECANPAY) must be rejected.
    for bad_ty in [
        EcdsaSighashType::None,
        EcdsaSighashType::Single,
        EcdsaSighashType::AllPlusAnyoneCanPay,
        EcdsaSighashType::NonePlusAnyoneCanPay,
        EcdsaSighashType::SinglePlusAnyoneCanPay,
    ] {
        let mut p = t.psbt.clone();
        p.inputs[0].sighash_type = Some(bad_ty.into());
        assert!(
            matches!(audit_psbt(&p.serialize(), &rules), Err(Error::Psbt(_))),
            "{bad_ty:?} must be rejected"
        );
    }

    // Taproot allows Default and All, but rejects None / Single / AnyoneCanPay.
    let tr_from = dec(&p2tr_bip86(NET, &key(1)));
    let t_tr = build_unsigned(&BuildPlan {
        from: &tr_from,
        to: &to,
        amount: Amount::from_sat(400_000),
        required: vec![],
        candidates: vec![utxo_for(&tr_from, 2, 0, 1_000_000)],
        payload: None,
        fee: FeePolicy::default(),
        fee_mode: FeeMode::SubtractFromAmount,
    })
    .unwrap();
    let tr_rules = AuditRules {
        wallet_script: &tr_from.script,
        allowed_recipients: std::slice::from_ref(&to.script),
        max_fee_sat: 5_000,
    };
    for ok_ty in [TapSighashType::Default, TapSighashType::All] {
        let mut p = t_tr.psbt.clone();
        p.inputs[0].sighash_type = Some(ok_ty.into());
        assert!(audit_psbt(&p.serialize(), &tr_rules).is_ok(), "{ok_ty:?}");
    }
    for bad_ty in [
        TapSighashType::None,
        TapSighashType::Single,
        TapSighashType::AllPlusAnyoneCanPay,
        TapSighashType::NonePlusAnyoneCanPay,
    ] {
        let mut p = t_tr.psbt.clone();
        p.inputs[0].sighash_type = Some(bad_ty.into());
        assert!(
            matches!(audit_psbt(&p.serialize(), &tr_rules), Err(Error::Psbt(_))),
            "{bad_ty:?}"
        );
    }
}

#[test]
fn audit_psbt_rejects_legacy_witness_utxo_spoofing_and_mismatch() {
    let legacy_from = dec(&p2pkh(NET, &key(1)));
    let to = dec(&p2wpkh(NET, &key(2)));
    let prev = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![TxOut {
            value: BAmount::from_sat(10_000_000),
            script_pubkey: legacy_from.script.clone(),
        }],
    };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint {
                txid: prev.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: BAmount::from_sat(99_000),
            script_pubkey: to.script.clone(),
        }],
    };
    let rules = AuditRules {
        wallet_script: &legacy_from.script,
        allowed_recipients: std::slice::from_ref(&to.script),
        max_fee_sat: 5_000,
    };

    // CVE-2020-14199 style attack: P2PKH input with forged lower witness_utxo and no non_witness_utxo.
    let mut spoofed = Psbt::from_unsigned_tx(tx.clone()).unwrap();
    spoofed.inputs[0].witness_utxo = Some(TxOut {
        value: BAmount::from_sat(100_000),
        script_pubkey: legacy_from.script.clone(),
    });
    assert_eq!(
        audit_psbt(&spoofed.serialize(), &rules).unwrap_err(),
        Error::InputNotVerified
    );

    // Mismatched witness_utxo vs non_witness_utxo must be rejected even on SegWit scripts.
    let segwit_from = dec(&p2wpkh(NET, &key(1)));
    let sw_prev = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![TxOut {
            value: BAmount::from_sat(1_000_000),
            script_pubkey: segwit_from.script.clone(),
        }],
    };
    let sw_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint {
                txid: sw_prev.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: BAmount::from_sat(999_000),
            script_pubkey: to.script.clone(),
        }],
    };
    let sw_rules = AuditRules {
        wallet_script: &segwit_from.script,
        allowed_recipients: std::slice::from_ref(&to.script),
        max_fee_sat: 5_000,
    };
    let mut mismatch = Psbt::from_unsigned_tx(sw_tx.clone()).unwrap();
    mismatch.inputs[0].non_witness_utxo = Some(sw_prev.clone());
    mismatch.inputs[0].witness_utxo = Some(TxOut {
        value: BAmount::from_sat(999_500),
        script_pubkey: segwit_from.script.clone(),
    });
    assert_eq!(
        audit_psbt(&mismatch.serialize(), &sw_rules).unwrap_err(),
        Error::InputNotVerified
    );

    // Matching witness_utxo + non_witness_utxo succeeds.
    mismatch.inputs[0].witness_utxo = Some(sw_prev.output[0].clone());
    assert_eq!(
        audit_psbt(&mismatch.serialize(), &sw_rules)
            .unwrap()
            .fee
            .sat(),
        1_000
    );

    // P2WSH witness_script that does not hash to the funding script must be rejected.
    let ws = Builder::new()
        .push_opcode(OP_PUSHNUM_2)
        .push_key(&key(11))
        .push_key(&key(12))
        .push_opcode(OP_PUSHNUM_2)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script();
    let p2wsh_addr = dec(&p2wsh(NET, &ws));
    let p2wsh_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: op(9, 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: BAmount::from_sat(999_000),
            script_pubkey: to.script.clone(),
        }],
    };
    let mut bad_ws = Psbt::from_unsigned_tx(p2wsh_tx).unwrap();
    bad_ws.inputs[0].witness_utxo = Some(TxOut {
        value: BAmount::from_sat(1_000_000),
        script_pubkey: p2wsh_addr.script.clone(),
    });
    bad_ws.inputs[0].witness_script = Some(ScriptBuf::from_bytes(vec![0x51]));
    assert_eq!(
        audit_psbt(&bad_ws.serialize(), &sw_rules).unwrap_err(),
        Error::InputNotVerified
    );
}

#[test]
fn audit_psbt_rejects_empty_and_duplicate_inputs_or_empty_outputs() {
    let from = dec(&p2wpkh(NET, &key(1)));
    let to = dec(&p2wpkh(NET, &key(2)));
    let rules = AuditRules {
        wallet_script: &from.script,
        allowed_recipients: std::slice::from_ref(&to.script),
        max_fee_sat: 5_000,
    };

    // Empty inputs.
    let empty_in = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![TxOut {
            value: BAmount::from_sat(1_000),
            script_pubkey: to.script.clone(),
        }],
    })
    .unwrap();
    assert!(audit_psbt(&empty_in.serialize(), &rules).is_err());

    // Empty outputs.
    let mut empty_out = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: op(1, 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![],
    })
    .unwrap();
    empty_out.inputs[0].witness_utxo = Some(TxOut {
        value: BAmount::from_sat(1_000),
        script_pubkey: from.script.clone(),
    });
    assert!(audit_psbt(&empty_out.serialize(), &rules).is_err());

    // Duplicate input outpoint.
    let mut dup = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: op(1, 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: op(1, 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: BAmount::from_sat(1_999_000),
            script_pubkey: to.script.clone(),
        }],
    })
    .unwrap();
    for inp in &mut dup.inputs {
        inp.witness_utxo = Some(TxOut {
            value: BAmount::from_sat(1_000_000),
            script_pubkey: from.script.clone(),
        });
    }
    assert_eq!(
        audit_psbt(&dup.serialize(), &rules).unwrap_err(),
        Error::DuplicateOutpoint
    );
}

#[test]
fn list_unspent_balance_and_build_enforce_entry_ownership() {
    let mut r = rig();
    let a = acct(1);
    let to = acct(2);
    let d = dec(&a.address);
    r.transport.push_ok(ok_reply("node-1"));
    r.transport
        .push_ok(utxos_reply(&d, &[(1, 0, "1")], 500, "node-1"));
    r.svc
        .list_unspent(&alice(), &a.address, Some(&a.pubkey), None)
        .unwrap();

    // Record Alice's cached token snapshot.
    r.transport.push_ok(json!({
        "result": [{"propertyId": 3, "ticker": "TL", "amount": 42, "available": 42, "reserved": 0, "margin": 0, "vesting": 0, "channel": 0}],
        "providerNodeId": "node-1"
    }));
    r.svc.balance(&alice(), &a.address).unwrap();

    // Bob cannot read Alice's UTXOs (with or without pubkey), nor build spending from her address.
    assert_eq!(
        r.svc
            .list_unspent(&bob(), &a.address, None, None)
            .unwrap_err(),
        Error::NotFound
    );
    assert_eq!(
        r.svc
            .list_unspent(&bob(), &a.address, Some(&a.pubkey), None)
            .unwrap_err(),
        Error::NotFound
    );
    let req = BuildTxRequest::from_json(
        &json!({
            "fromKeyPair": {"address": a.address},
            "toKeyPair": {"address": to.address},
            "amount": 0.1,
            "network": "LTCTEST",
        }),
        None,
    )
    .unwrap();
    assert_eq!(
        r.svc.build_unsigned(&bob(), &req).unwrap_err(),
        Error::NotFound
    );

    // When provider is down, Bob must NOT receive Alice's cached token balances.
    r.transport
        .push_ok(json!({"ok": false, "error": "provider down"}));
    assert_eq!(
        r.svc.balance(&bob(), &a.address).unwrap_err(),
        Error::Upstream("provider down".into())
    );
    // When provider succeeds for Bob, Alice's cached token snapshot must NOT be overwritten.
    r.transport.push_ok(json!({
        "result": [{"propertyId": 9, "ticker": "EVIL", "amount": 999, "available": 999, "reserved": 0, "margin": 0, "vesting": 0, "channel": 0}],
        "providerNodeId": "node-evil"
    }));
    r.svc.balance(&bob(), &a.address).unwrap();
    let alice_tok = r
        .svc
        .registry
        .entry(&a.address)
        .unwrap()
        .token_snapshot
        .as_ref()
        .unwrap();
    assert_eq!(alice_tok.balances[0].property_id, "3");

    // Admin / ReadAll still retains access.
    r.transport
        .push_ok(utxos_reply(&d, &[(1, 0, "1")], 501, "node-1"));
    assert!(r.svc.list_unspent(&admin(), &a.address, None, None).is_ok());
}

#[test]
fn non_owner_register_and_import_cannot_mutate_existing_entry_metadata() {
    let mut r = rig();
    let a = acct(1);
    // Initial registration fails on provider so entry is unimported with Alice's error.
    r.transport
        .push_ok(json!({"ok": false, "error": "temporary outage"}));
    assert!(r.svc.import_pubkey(&alice(), &a).is_err());
    let before = r.svc.registry.entry(&a.address).unwrap().clone();
    assert_eq!(before.last_error.as_deref(), Some("temporary outage"));

    // Mallory registering the same valid (address, pubkey) cannot tamper with Alice's metadata.
    r.clock.advance(500);
    let out = r
        .svc
        .registry
        .register(
            &bob(),
            &a,
            &RegisterOpts {
                source: Some("mallory-source".into()),
                imported: true,
                provider_node_id: Some("mallory-node".into()),
                error: Some("mallory-error".into()),
            },
        )
        .unwrap();
    assert!(!out.created);
    assert_eq!(r.svc.registry.entry(&a.address).unwrap(), &before);

    // Mallory calling import_pubkey on Alice's unimported entry must not hit provider or touch entry.
    let calls_before = r.transport.calls().len();
    let imp = r.svc.import_pubkey(&bob(), &a).unwrap();
    assert!(!imp.imported && imp.skipped);
    assert_eq!(r.transport.calls().len(), calls_before);
    assert_eq!(r.svc.registry.entry(&a.address).unwrap(), &before);
}

#[test]
fn build_trade_unsigned_rejects_unverified_inputs_zero_oracle_and_excess_commits() {
    let mut r = rig();
    let (buyer, seller) = (acct(1), acct(2));
    let ws = Builder::new()
        .push_opcode(OP_PUSHNUM_2)
        .push_key(&key(11))
        .push_key(&key(12))
        .push_opcode(OP_PUSHNUM_2)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script();
    let channel = dec(&p2wsh(NET, &ws));
    let oracle = FakeOracle::new();

    // Zero-sat oracle output is rejected.
    oracle.insert(
        op(7, 1),
        OracleOutput {
            amount_sat: 0,
            script_pubkey: channel.script.to_bytes(),
            confirmations: 3,
        },
    );
    let req_zero = TradeTxRequest::from_json(&json!({
        "buyerKeyPair": {"address": buyer.address, "pubkey": buyer.pubkey},
        "sellerKeyPair": {"address": seller.address},
        "amount": 0.003,
        "network": "LTCTEST",
        "commitUTXOs": [{"txid": txid(7).to_string(), "vout": 1, "redeemScript": hex(ws.as_bytes())}],
    }))
    .unwrap();
    assert_eq!(
        r.svc
            .build_trade_unsigned(&alice(), &req_zero, &mut oracle.clone())
            .unwrap_err(),
        Error::InputNotVerified
    );

    // Excess commit_utxos rejected before calling oracle.
    let too_many = TradeTxRequest {
        network: "LTCTEST".into(),
        buyer_address: buyer.address.clone(),
        buyer_pubkey: Some(buyer.pubkey.clone()),
        seller_address: seller.address.clone(),
        amount: Amount::from_sat(10_000),
        payload: None,
        commit_utxos: (0..=MAX_INPUTS)
            .map(|i| CommitRef {
                outpoint: op(1, i as u32),
                redeem_script: None,
            })
            .collect(),
        inputs: vec![],
    };
    assert!(matches!(
        r.svc
            .build_trade_unsigned(&alice(), &too_many, &mut oracle.clone()),
        Err(Error::TooMany { what: "inputs", .. })
    ));

    // Unverified caller-supplied `inputs` must return InputNotVerified instead of being ignored.
    oracle.insert(
        op(7, 1),
        OracleOutput {
            amount_sat: 200_000,
            script_pubkey: channel.script.to_bytes(),
            confirmations: 3,
        },
    );
    r.transport.push_ok(ok_reply("node-1"));
    r.transport.push_ok(utxos_reply(
        &dec(&buyer.address),
        &[(1, 0, "0.01")],
        900,
        "node-1",
    ));
    let req_unverified = TradeTxRequest::from_json(&json!({
        "buyerKeyPair": {"address": buyer.address, "pubkey": buyer.pubkey},
        "sellerKeyPair": {"address": seller.address},
        "amount": 0.003,
        "network": "LTCTEST",
        "commitUTXOs": [{"txid": txid(7).to_string(), "vout": 1, "redeemScript": hex(ws.as_bytes())}],
        "inputs": [{"txid": txid(1).to_string(), "vout": 0}, {"txid": txid(99).to_string(), "vout": 0}],
    }))
    .unwrap();
    assert_eq!(
        r.svc
            .build_trade_unsigned(&alice(), &req_unverified, &mut oracle.clone())
            .unwrap_err(),
        Error::InputNotVerified
    );
}

#[test]
fn broadcast_rejects_empty_duplicate_and_over_max_money_txs() {
    let mut r = rig();
    let d = dec(&acct(1).address);
    let sig_wit = Witness::from_slice(&[vec![1u8; 71], vec![2u8; 33]]);

    // 0 inputs.
    let no_in = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![TxOut {
            value: BAmount::from_sat(1_000),
            script_pubkey: d.script.clone(),
        }],
    };
    assert!(r
        .svc
        .broadcast(&alice(), &bitcoin::consensus::encode::serialize_hex(&no_in))
        .is_err());

    // 0 outputs.
    let no_out = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: op(1, 0),
            witness: sig_wit.clone(),
            ..Default::default()
        }],
        output: vec![],
    };
    assert!(r
        .svc
        .broadcast(
            &alice(),
            &bitcoin::consensus::encode::serialize_hex(&no_out)
        )
        .is_err());

    // Duplicate inputs.
    let dup_in = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: op(1, 0),
                witness: sig_wit.clone(),
                ..Default::default()
            },
            TxIn {
                previous_output: op(1, 0),
                witness: sig_wit.clone(),
                ..Default::default()
            },
        ],
        output: vec![TxOut {
            value: BAmount::from_sat(1_000),
            script_pubkey: d.script.clone(),
        }],
    };
    assert_eq!(
        r.svc
            .broadcast(
                &alice(),
                &bitcoin::consensus::encode::serialize_hex(&dup_in)
            )
            .unwrap_err(),
        Error::DuplicateOutpoint
    );

    // Over chain max money (84M LTC).
    let huge = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: op(1, 0),
            witness: sig_wit,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: BAmount::from_sat(Network::LTC_TEST.max_money_sats() + 1),
            script_pubkey: d.script.clone(),
        }],
    };
    assert!(r
        .svc
        .broadcast(&alice(), &bitcoin::consensus::encode::serialize_hex(&huge))
        .is_err());
    assert!(r.transport.calls().is_empty());
}

#[test]
fn rpc_allocated_and_payload_enforce_types_and_size_bounds() {
    let t = FakeTransport::new();
    let mut g = Gateway::new(Router::new("tradelayer.rpc", NET, t.clone()));

    // Non-string service/network/preferredProviderNodeId must be rejected with 400.
    for body in [
        json!({"service": 123}),
        json!({"service": ["tradelayer.rpc"]}),
        json!({"network": 123}),
        json!({"network": true}),
        json!({"preferredProviderNodeId": 99}),
    ] {
        let rep = g.handle_allocated(&alice(), "node-1", "tl_getinfo", &body, &mut NoHooks);
        assert_eq!(rep.status, 400, "{body}");
    }
    assert!(t.calls().is_empty());

    // Oversized payload params rejected before reaching encoder.
    let big =
        json!({"params": {"type": "attestation", "blob": "a".repeat(MAX_PARAMS_BYTES + 100)}});
    let rep = g.handle_payload(&big, &FakeEncoder);
    assert_eq!(rep.status, 400);
    assert_eq!(rep.body["error"]["code"], "BAD_PAYLOAD_REQUEST");
}

#[test]
fn persist_and_registry_validate_tokens_cache_duplicates_and_monotonic_heights() {
    // decimal_text rejects malformed numbers that serde_json cannot parse as JSON numbers.
    for bad in [
        json!("1."),
        json!("01"),
        json!("00.5"),
        json!("{\"evil\":1}"),
        json!("1.123456789"),
    ] {
        assert_eq!(persist::decimal_text(&bad), None, "{bad}");
    }
    for ok in [json!("0"), json!("0.5"), json!("12.34567890"), json!(0)] {
        assert!(persist::decimal_text(&ok).is_some(), "{ok}");
    }

    let store = MemoryStore::new();
    let clock = ManualClock::new(1_000);
    let mut reg = registry(store.clone(), clock.clone());
    let a = acct(1);
    reg.register(&alice(), &a, &RegisterOpts::default())
        .unwrap();

    // JSON injection in record_token_snapshot is rejected.
    let bad_tok = TokenBalance {
        property_id: "1".into(),
        ticker: None,
        amount: "{\"injected\":true}".into(),
        available: "0".into(),
        reserved: "0".into(),
        margin: "0".into(),
        vesting: "0".into(),
        channel: "0".into(),
    };
    assert!(reg
        .record_token_snapshot(&provider(), &a.address, vec![bad_tok], None, None)
        .is_err());

    // record_trade_layer_snapshot rejects bad method names, oversized summary, and sanitizes node id.
    let mk = |summary: Option<serde_json::Value>, node: Option<&str>| MethodSnapshot {
        updated_at: 1,
        route: Some("/rpc/x\n".into()),
        address: None,
        provider_node_id: node.map(str::to_string),
        network: None,
        source_endpoint: None,
        summary,
        payload: json!({"ok": 1}),
    };
    assert!(reg
        .record_trade_layer_snapshot(&provider(), "bad\nmethod", mk(None, None))
        .is_err());
    let huge_sum = json!({"k": "a".repeat(Limits::default().max_payload_bytes + 10)});
    assert!(!reg
        .record_trade_layer_snapshot(&provider(), "tl_getinfo", mk(Some(huge_sum), None))
        .unwrap());
    assert!(reg
        .record_trade_layer_snapshot(&provider(), "tl_getinfo", mk(None, Some("evil\n<id>")))
        .unwrap());
    let snap = &reg.state().trade_layer["tl_getinfo"];
    assert_eq!(snap.provider_node_id, None);
    assert_eq!(snap.route.as_deref(), Some("/rpc/x"));

    // Monotonic last_scanned_height: a snapshot at height 150 must not regress last_scanned_height 200.
    reg.mark_scan_coverage(&provider(), &a.address, Some(200), Some("n1"), None)
        .unwrap();
    reg.record_utxo_snapshot(
        &provider(),
        SnapshotInput {
            address: a.address.clone(),
            utxos: vec![utxo_for(&dec(&a.address), 1, 0, 5_000)],
            scanned_height: Some(150),
            scan_source_node_id: Some("n1".into()),
            scan_state: Some(ScanState::Live),
            first_funding_height: None,
            first_funding_txid: None,
        },
    )
    .unwrap();
    let e = reg.entry(&a.address).unwrap();
    assert_eq!(e.last_snapshot_height, Some(150));
    assert_eq!(e.last_scanned_height, Some(200));

    // persist::decode rejects duplicate entry overwrite and missing/non-string network on v2 docs.
    let dup_doc = json!({
        "version": 2,
        "network": "LTCTEST",
        "entries": [
            {"address": a.address, "pubkey": a.pubkey, "owner": "alice"},
            {"address": a.address, "pubkey": a.pubkey, "owner": "mallory"},
        ]
    })
    .to_string();
    let (st, rep) =
        persist::decode(&dup_doc, NET, &Limits::default(), &Policy::default(), 1).unwrap();
    assert_eq!(rep.loaded, 1);
    assert_eq!(rep.dropped_invalid, 1);
    assert_eq!(
        st.entries[&a.address].owner.as_ref().unwrap().as_str(),
        "alice"
    );

    let no_net_v2 = json!({"version": 2, "entries": []}).to_string();
    assert!(persist::decode(&no_net_v2, NET, &Limits::default(), &Policy::default(), 1).is_err());
    let bad_net = json!({"version": 2, "network": 123, "entries": []}).to_string();
    assert!(persist::decode(&bad_net, NET, &Limits::default(), &Policy::default(), 1).is_err());

    // SoChain rejects external UTXOs exceeding chain max money.
    let btc_addr = decode_address(&p2wpkh(Network::BTC, &key(1)), Network::BTC).unwrap();
    let ext = FakeExternal::new();
    let over_max = json!({
        "status": "success",
        "data": {
            "outputs": [{
                "hash": txid(1).to_string(),
                "index": 0,
                "value": "21000001",
                "block": 10,
                "confirmations": 5,
                "script": hex(btc_addr.script.as_bytes()),
            }]
        }
    })
    .to_string();
    ext.set_page(&btc_addr.text, 1, 200, &over_max);
    assert!(
        fetch_external_snapshot(&mut ext.clone(), &btc_addr, 1, &ExternalLimits::default())
            .is_err()
    );
}

#[test]
fn attestation_normalizes_banned_countries_respects_zero_cache_and_parses_large_xff() {
    let intel = FakeIpIntel::new();
    intel.set_ipinfo(Ok(json!({"ip": "203.0.113.5", "country": "US"})));
    let mut svc = AttestationService::new(
        AttestationConfig {
            banned_countries: vec![" us ".into()],
            max_cache_entries: 0,
            ..AttestationConfig::default()
        },
        intel,
        ManualClock::new(1_000),
    );
    let r = svc.check_ip("203.0.113.5").unwrap();
    assert!(
        r.is_blocked,
        "lowercase/whitespace banned country must still block"
    );
    assert_eq!(svc.cache_len(), 0, "max_cache_entries=0 must never cache");

    // Large XFF header extracts right-most trusted hop without failing.
    let mut headers = BTreeMap::new();
    let mut xff = "198.51.100.1,".repeat(5_000);
    xff.push_str("203.0.113.42, 10.0.0.1");
    headers.insert("x-forwarded-for".into(), xff);
    let pol = ClientIpPolicy {
        trust_proxy_headers: true,
        xff_trusted_hops: 2,
        allow_body_override: false,
    };
    assert_eq!(
        client_ip(&pol, "10.0.0.9", &headers, None).as_deref(),
        Some("203.0.113.42")
    );
}
