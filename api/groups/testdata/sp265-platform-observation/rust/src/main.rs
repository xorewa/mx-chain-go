// A typed positive subset of the exact existing R86 public presentation.
// No SDK, endpoint, signing, general schema validation or source admission.
use serde::{Deserialize, Serialize};
use std::{env, fs, path::Path};

#[derive(Debug, Deserialize, Serialize)]
struct Envelope {
    data: Report,
    error: String,
    code: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    schema_version: String,
    availability: String,
    subject: Subject,
    observations: Option<Vec<Limitation>>,
    reported_at_ms: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Subject {
    record_ref: Option<String>,
    effect_ref: Option<String>,
    context_ref: Option<String>,
    transaction_hash: Option<String>,
    original_transaction_hash: Option<String>,
    original_batch_id: Option<String>,
    original_batch_ref: Option<String>,
    token_id: Option<String>,
    token_nonce: Option<String>,
    holder_address: Option<String>,
    beneficiary_address: Option<String>,
    policy_version_ref: Option<String>,
    policy_epoch: Option<u32>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Limitation {
    observation_ref: Option<String>,
    kind: String,
    availability: String,
    state: String,
    subject: Subject,
    provenance: Option<ReportedProvenance>,
    finality_basis: Option<ReportedBasis>,
    values: Option<Vec<ReportedValue>>,
    original_values: Option<Vec<ReportedValue>>,
    gas_refund: Option<ReportedRefund>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportedProvenance {
    producer_id: Option<String>,
    producer_version: Option<String>,
    producer_commit_id: Option<String>,
    basis_ref: Option<String>,
    execution_object_hash: Option<String>,
    execution_shard: Option<u32>,
    as_of_block_hash: Option<String>,
    as_of_block_nonce: Option<String>,
    as_of_block_round: Option<String>,
    as_of_shard: Option<u32>,
    observed_at_ms: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportedBasis {
    membership_kind: String,
    block_hash: Option<String>,
    block_nonce: Option<String>,
    block_round: Option<String>,
    block_epoch: Option<u32>,
    block_shard: Option<u32>,
    miniblock_hash: Option<String>,
    transaction_hash: Option<String>,
    subject_result_hash: Option<String>,
    execution_header_hash: Option<String>,
    execution_header_nonce: Option<String>,
    execution_header_round: Option<String>,
    execution_header_epoch: Option<u32>,
    finality_at_block_hash: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportedValue {
    token_id: String,
    token_nonce: Option<String>,
    quantity_atomic: String,
    unit: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportedRefund {
    token_id: Option<String>,
    amount_atomic: Option<String>,
    amount_unit: Option<String>,
    gas_units: Option<String>,
    gas_unit: Option<String>,
    presentation_class: String,
}
fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(args.len(), 2);
    let wire_dir = Path::new(&args[1]);
    let cases = [
        (
            "unknown-report",
            "ASSET-34cd56",
            None,
            "UNKNOWN",
            Some("2000"),
        ),
        (
            "available-empty",
            "PUBLIC-12ab34",
            Some("18446744073709551615"),
            "AVAILABLE",
            None,
        ),
    ];
    for (name, id, nonce, availability, reported_at) in cases {
        let file = format!("{name}.json");
        let wire = fs::read(wire_dir.join(&file)).unwrap();
        let env: Envelope = serde_json::from_slice(&wire).unwrap();
        assert_eq!(env.code, "successful");
        assert!(env.error.is_empty());
        assert_eq!(env.data.schema_version, "drwa-observation-v1");
        assert_eq!(env.data.availability, availability);
        assert_eq!(env.data.reported_at_ms.as_deref(), reported_at);
        let subject = &env.data.subject;
        assert_eq!(subject.token_id.as_deref(), Some(id));
        assert_eq!(subject.token_nonce.as_deref(), nonce);
        assert!(subject.transaction_hash.is_none());
        if let Some(n) = nonce {
            let exact: u64 = subject.token_nonce.as_ref().unwrap().parse().unwrap();
            assert_eq!(exact.to_string(), n);
        }
        if availability == "UNKNOWN" {
            assert!(env.data.observations.is_none());
        } else {
            assert!(env.data.observations.as_ref().unwrap().is_empty());
        }
        assert_eq!(serde_json::to_vec(&env).unwrap(), wire);
        println!("{name} Rust typed positive byte-exact PASS");
    }

    let wire = fs::read(wire_dir.join("all-kind-limitations.json")).unwrap();
    let env: Envelope = serde_json::from_slice(&wire).unwrap();
    assert_eq!(env.code, "successful");
    assert!(env.error.is_empty());
    assert_eq!(env.data.schema_version, "drwa-observation-v1");
    assert_eq!(env.data.availability, "AVAILABLE");
    assert!(env.data.reported_at_ms.is_none());
    let kinds = [
        "SUBMISSION",
        "PROVISIONAL_EXECUTION",
        "CANONICAL_FINALITY",
        "VALUE_SETTLEMENT",
        "VALUE_RETURN",
        "ECONOMIC_GAS_REFUND",
        "SOURCE_COMPLETION",
        "PREFLIGHT_ADVISORY",
    ];
    let rows = env.data.observations.as_ref().unwrap();
    assert_eq!(rows.len(), 16);
    for (row, (kind, label)) in rows.iter().zip(kinds.into_iter().flat_map(|kind| {
        ["UNKNOWN", "UNAVAILABLE"]
            .into_iter()
            .map(move |label| (kind, label))
    })) {
        assert_eq!(row.kind, kind);
        assert_eq!(row.availability, label);
        assert_eq!(row.state, label);
        assert_eq!(row.subject.token_id.as_deref(), Some("PUBLIC-12ab34"));
        assert_eq!(
            row.subject.token_nonce.as_deref(),
            Some("18446744073709551615")
        );
        assert!(row.observation_ref.is_none());
        assert!(row.provenance.is_none());
        assert!(row.finality_basis.is_none());
        assert!(row.values.is_none());
        assert!(row.original_values.is_none());
        assert!(row.gas_refund.is_none());
    }
    assert_eq!(serde_json::to_vec(&env).unwrap(), wire);
    println!("all-kind-limitations Rust 16/16 typed positive byte-exact PASS");

    let wire = fs::read(wire_dir.join("reported-display-supplier.json")).unwrap();
    let env: Envelope = serde_json::from_slice(&wire).unwrap();
    let rows = env.data.observations.as_ref().unwrap();
    let states = [
        "ACKNOWLEDGED",
        "SOURCE_ACCEPTED",
        "OBSERVED",
        "FINALIZED",
        "SETTLED",
        "GENERATED",
        "IN_TRANSIT",
        "CREDITED",
        "REPORTED",
        "COMPLETED",
        "ADVISORY",
        "INDETERMINATE",
        "UNKNOWN",
        "UNKNOWN",
        "UNKNOWN",
        "UNAVAILABLE",
    ];
    assert_eq!(
        rows.iter().map(|r| r.state.as_str()).collect::<Vec<_>>(),
        states
    );
    assert_eq!(
        rows[2]
            .provenance
            .as_ref()
            .unwrap()
            .as_of_block_nonce
            .as_deref(),
        Some("9007199254740993")
    );
    assert_eq!(
        rows[4].values.as_ref().unwrap()[0].quantity_atomic,
        "1000000000000000000000000000000"
    );
    assert!(rows[5].values.as_ref().unwrap().is_empty());
    assert_eq!(
        rows[5].original_values.as_ref().unwrap()[0].quantity_atomic,
        "1000000000000000000000000000000"
    );
    let refund = rows[8].gas_refund.as_ref().unwrap();
    assert_eq!(refund.amount_atomic.as_deref(), Some("0"));
    assert_eq!(refund.gas_units.as_deref(), Some("15"));
    assert_eq!(serde_json::to_vec(&env).unwrap(), wire);
    println!("reported-display-supplier Rust 16/16 typed byte-exact PASS");
}
