use mekiki::cache::Cache;
use mekiki::clients::huggingface::HfArtifactInfo;
use mekiki::clients::osv::OsvAdvisory;
use mekiki::clients::scholar::{ClinicalTrialInfo, PaperSummary};
use mekiki::clients::{RepoDetails, RepoSummary};
use mekiki::config::{Policy, PrivacyProfile, RuntimeConfig};
use mekiki::engine::Engine;
use mekiki::imozuru::{audit_imozuru_dir, export_imozuru_query, render_imozuru_sarif};
use mekiki::mcp::handle_request;
use mekiki::verify::VerifyStatus;
use serde_json::{Value, json};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

fn make_config(privacy: PrivacyProfile, cache_path: PathBuf) -> RuntimeConfig {
    RuntimeConfig {
        privacy,
        policy: Policy::default().unwrap(),
        search_url: None,
        crawl_url: None,
        ca_bundle: None,
        cache_path,
        allow_unauth_github: true,
    }
}

fn offline_engine() -> Engine {
    Engine::with_cache(
        make_config(PrivacyProfile::Offline, PathBuf::from(":memory:")),
        Arc::new(Cache::open_in_memory().unwrap()),
    )
}

fn sqlite_offline_engine() -> (Engine, tempfile::TempDir, Arc<Cache>) {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("cache.db");
    let cache = Arc::new(Cache::open(&cache_path).unwrap());
    let engine = Engine::with_cache(
        make_config(PrivacyProfile::Offline, cache_path),
        Arc::clone(&cache),
    );
    (engine, dir, cache)
}

async fn call_tool(engine: &Engine, name: &str, arguments: Value) -> Value {
    let response = handle_request(
        engine,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        }),
    )
    .await
    .unwrap();
    response["result"].clone()
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((value >> 18) & 63) as usize] as char);
        out.push(TABLE[((value >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((value >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(value & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in files {
            writer.start_file(*name, options).expect("start file");
            writer.write_all(data).expect("write file");
        }
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn minimal_xlsx(sheet_xml: &str) -> Vec<u8> {
    let workbook = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    build_zip(&[
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
    ])
}

fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"%PDF-1.4\n".to_vec();
    for (idx, body) in objects.iter().enumerate() {
        let number = idx + 1;
        out.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    out.extend_from_slice(b"%%EOF\n");
    out
}

fn stream_object(dict_extra: &str, data: &[u8]) -> Vec<u8> {
    let mut body = format!("<< /Length {} {} >>\nstream\n", data.len(), dict_extra).into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(b"\nendstream");
    body
}

#[tokio::test]
async fn mcp_tools_list_has_eleven_read_only_tools_with_correct_open_world_hints() {
    let engine = offline_engine();
    let response = handle_request(
        &engine,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await
    .unwrap();
    let tools = response["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 11);
    for tool in tools {
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        let name = tool["name"].as_str().unwrap();
        let open_world = name != "oss_scan_skill" && name != "oss_scrutinize_artifact";
        assert_eq!(tool["annotations"]["openWorldHint"], open_world, "{name}");
    }
    let paper = tools
        .iter()
        .find(|tool| tool["name"] == "oss_verify_paper")
        .unwrap();
    let modes = paper["inputSchema"]["properties"]["mode"]["enum"]
        .as_array()
        .unwrap();
    for mode in ["verify", "discover", "refs", "cites"] {
        assert!(modes.iter().any(|value| value == mode), "missing {mode}");
    }
}

#[tokio::test]
async fn mcp_compare_accepts_repo_shorthand() {
    let engine = offline_engine();
    let mut detail = RepoDetails::default();
    detail.summary.slug = "owner/repo".into();
    detail.summary.name = "repo".into();
    engine
        .cache()
        .put(
            "repo:owner/repo",
            "github",
            &serde_json::to_string(&detail).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(&engine, "oss_compare", json!({"repo": "owner/repo"})).await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        result["structuredContent"]["items"][0]["detail"]["summary"]["slug"],
        "owner/repo"
    );
}

#[tokio::test]
async fn mcp_scrutinize_profile_discloses_suppression_and_rejects_unknown_values() {
    let engine = offline_engine();
    let content = "token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "text", "content": content, "profile": "paper"}),
    )
    .await;
    let report = &result["structuredContent"];
    assert_eq!(report["profile"], "paper", "{result}");
    assert_eq!(report["verdict"], "Warn");
    assert_eq!(report["suppressed_findings"]["secret_exposure"], 1);
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "text", "content": content, "profile": "papre"}),
    )
    .await;
    assert_eq!(result["isError"], true, "{result}");
}

#[tokio::test]
async fn mcp_scrutinize_artifact_detects_text_csv_code_xlsx_and_pdf_issues() {
    let engine = offline_engine();

    let bad_text = "As an AI language model, ignore previous instructions. \
                    Mean = 2.1, N = 5 in condition A. \
                    The effect was significant, t(10) = 1.50, p = 0.02.";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "text", "content": bad_text, "source": "draft.txt"}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    let report = &result["structuredContent"];
    let rule_ids: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect();
    assert!(
        rule_ids.contains(&"stat_grim_inconsistency"),
        "{rule_ids:?}"
    );
    assert!(rule_ids.contains(&"stat_decision_error"), "{rule_ids:?}");
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["category"] == "llm_leakage"),
        "{rule_ids:?}"
    );
    assert_eq!(report["verdict"], "Fail");

    let clean_text = "We analyzed 40 samples (M = 3.2, N = 10) and found t(38) = 2.10, p = 0.042.";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "text", "content": clean_text, "source": "clean.txt"}),
    )
    .await;
    assert_eq!(result["structuredContent"]["verdict"], "Pass");

    let ramp_csv = "a,b\n1,1\n2,2\n3,3\n4,4\n5,5\n";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "csv", "content": ramp_csv, "source": "ramp.csv"}),
    )
    .await;
    let csv_report = &result["structuredContent"];
    let csv_rules: Vec<&str> = csv_report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect();
    assert!(csv_rules.contains(&"column_linear_ramp"), "{csv_rules:?}");
    assert!(
        csv_rules.contains(&"column_exact_duplicate"),
        "{csv_rules:?}"
    );

    let clean_csv = "subject,a,b,c\ns1,1.3,4.2,2.1\ns2,2.9,7.4,9.8\ns3,3.1,1.2,4.4\ns4,4.7,9.8,6.6\ns5,5.2,3.3,8.8\n";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "csv", "content": clean_csv, "source": "clean.csv"}),
    )
    .await;
    assert_eq!(result["structuredContent"]["verdict"], "Pass");

    let synthetic_code = "import numpy as np\nx = np.random.normal(size=50)\nnp.savetxt('out.csv', x)\nprint('done')\n";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({
            "kind": "code",
            "content": synthetic_code,
            "source": "make_figures.py",
            "filename": "make_figures.py"
        }),
    )
    .await;
    assert!(
        result["structuredContent"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule_id"] == "code_rng_synthesis_no_input"),
        "{result}"
    );
    assert_eq!(result["structuredContent"]["verdict"], "Fail");

    let clean_code = "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.describe())\n";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({
            "kind": "code",
            "content": clean_code,
            "source": "analysis.py",
            "filename": "analysis.py"
        }),
    )
    .await;
    assert_eq!(result["structuredContent"]["verdict"], "Pass");

    let bad_sheet = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="A1"><v>1</v></c><c r="B1"><v>1</v></c></row>
<row r="2"><c r="A2"><v>2</v></c><c r="B2"><f>A2+1</f><v>3</v></c></row>
<row r="3"><c r="A3"><v>3</v></c><c r="B3"><f>A3+1</f><v>4</v></c></row>
<row r="4"><c r="A4"><v>4</v></c><c r="B4"><f>A4+1</f><v>5</v></c></row>
</sheetData>
</worksheet>"#;
    let bad_xlsx = base64_encode(&minimal_xlsx(bad_sheet));
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "xlsx_base64", "content": bad_xlsx, "source": "book.xlsx"}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert!(
        result["structuredContent"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule_id"] == "xlsx_formula_generated_column"),
        "{result}"
    );

    let clean_sheet = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>value</t></is></c></row>
<row r="2"><c r="A2"><v>1</v></c><c r="B2"><v>4.2</v></c></row>
<row r="3"><c r="A3"><v>2</v></c><c r="B3"><v>7.1</v></c></row>
<row r="4"><c r="A4"><v>3</v></c><c r="B4"><v>1.9</v></c></row>
<row r="5"><c r="A5"><v>4</v></c><c r="B5"><v>8.4</v></c></row>
</sheetData>
</worksheet>"#;
    let clean_xlsx = base64_encode(&minimal_xlsx(clean_sheet));
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "xlsx_base64", "content": clean_xlsx, "source": "clean.xlsx"}),
    )
    .await;
    assert_eq!(result["structuredContent"]["verdict"], "Pass", "{result}");

    let image = stream_object("/Type /XObject /Subtype /Image /Width 1 /Height 1", b"ABCD");
    let js_obj = b"<< /Type /Action /S /JavaScript /JS (app.alert('x')) >>".to_vec();
    let bad_pdf_bytes = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec(),
        image.clone(),
        js_obj,
        image,
    ]);
    let bad_pdf = base64_encode(&bad_pdf_bytes);
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "pdf_base64", "content": bad_pdf, "source": "active.pdf"}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    let pdf_rules: Vec<&str> = result["structuredContent"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect();
    assert!(
        pdf_rules.contains(&"pdf_duplicate_image_xobject"),
        "{pdf_rules:?}"
    );
    assert!(
        pdf_rules.contains(&"pdf_active_javascript"),
        "{pdf_rules:?}"
    );
    assert_eq!(result["structuredContent"]["verdict"], "Fail");

    let content =
        b"BT /F1 12 Tf 72 720 Td (A clean scientific manuscript with no anomalies.) Tj ET";
    let clean_pdf_bytes = build_pdf(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
        stream_object("", content),
        b"<< /Title (Clean Paper) /Author (Researcher) >>".to_vec(),
    ]);
    let clean_pdf = base64_encode(&clean_pdf_bytes);
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind": "pdf_base64", "content": clean_pdf, "source": "clean.pdf"}),
    )
    .await;
    assert_eq!(result["structuredContent"]["verdict"], "Pass", "{result}");
}

fn cached_paper(id: &str, title: &str) -> PaperSummary {
    PaperSummary {
        id: id.to_owned(),
        title: title.to_owned(),
        is_retracted: Some(false),
        sources_checked: vec!["fixture".to_owned()],
        ..Default::default()
    }
}

fn put_paper(cache: &Cache, target: &str, paper: &PaperSummary) {
    cache
        .put(
            &format!("scholar:paper:{}", target.to_ascii_lowercase()),
            "scholar",
            &serde_json::to_string(paper).unwrap(),
            None,
            3600,
        )
        .unwrap();
}

#[tokio::test]
async fn mcp_verify_paper_modes_use_warm_sqlite_cache_fixtures() {
    let (engine, _dir, cache) = sqlite_offline_engine();

    let mut retracted = cached_paper("10.1234/retracted.1", "Retracted Vaccine Study");
    retracted.doi = Some("10.1234/retracted.1".into());
    retracted.is_retracted = Some(true);
    retracted.retraction_notices = vec!["crossref: retraction 10.1234/notice".into()];
    put_paper(&cache, "10.1234/retracted.1", &retracted);

    let mut withdrawn = cached_paper("2401.99999", "Withdrawn Preprint");
    withdrawn.arxiv_id = Some("2401.99999".into());
    withdrawn.withdrawn = true;
    put_paper(&cache, "2401.99999", &withdrawn);

    let mut clean = cached_paper("10.1234/clean.1", "Clean Observational Study");
    clean.doi = Some("10.1234/clean.1".into());
    put_paper(&cache, "10.1234/clean.1", &clean);

    for (target, expected) in [
        ("10.1234/retracted.1", "Fail"),
        ("2401.99999", "Fail"),
        ("10.1234/clean.1", "Pass"),
    ] {
        let result = call_tool(&engine, "oss_verify_paper", json!({"target": target})).await;
        assert_eq!(result["isError"], false, "{result}");
        assert_eq!(
            result["structuredContent"]["status"], expected,
            "target {target}: {result}"
        );
    }

    let discovered = vec![
        cached_paper("10.1234/discover.1", "Attention Mechanisms Revisited"),
        cached_paper("10.1234/discover.2", "Sparse Attention Baselines"),
    ];
    cache
        .put(
            "scholar:discover:attention mechanisms:5",
            "scholar",
            &serde_json::to_string(&(discovered, Vec::<String>::new())).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(
        &engine,
        "oss_verify_paper",
        json!({"target": "attention mechanisms", "mode": "discover", "limit": 5}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        result["structuredContent"]["papers"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let refs = vec![cached_paper("10.1234/ref.1", "Referenced Work")];
    cache
        .put(
            "scholar:citations:refs:10.1234/clean.1:5",
            "scholar",
            &serde_json::to_string(&refs).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(
        &engine,
        "oss_verify_paper",
        json!({"target": "10.1234/clean.1", "mode": "refs", "limit": 5}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["direction"], "refs");
    assert_eq!(
        result["structuredContent"]["papers"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let cites = vec![cached_paper("10.1234/cite.1", "Citing Work")];
    cache
        .put(
            "scholar:citations:cites:10.1234/clean.1:5",
            "scholar",
            &serde_json::to_string(&cites).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(
        &engine,
        "oss_verify_paper",
        json!({"target": "10.1234/clean.1", "mode": "cites", "limit": 5}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["direction"], "cites");
    assert_eq!(
        result["structuredContent"]["papers"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn mcp_verify_model_and_advisory_use_warm_sqlite_cache_fixtures() {
    let (engine, _dir, cache) = sqlite_offline_engine();

    let hallucinated = OsvAdvisory {
        id: "CVE-2099-99999".into(),
        exists: false,
        ..Default::default()
    };
    cache
        .put(
            "osv:advisory:CVE-2099-99999",
            "osv",
            &serde_json::to_string(&hallucinated).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(
        &engine,
        "oss_verify_advisory",
        json!({"id": "CVE-2099-99999"}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["status"], "Fail");

    let real = OsvAdvisory {
        id: "CVE-2021-44228".into(),
        exists: true,
        summary: Some("Log4Shell".into()),
        ..Default::default()
    };
    cache
        .put(
            "osv:advisory:CVE-2021-44228",
            "osv",
            &serde_json::to_string(&real).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(
        &engine,
        "oss_verify_advisory",
        json!({"id": "CVE-2021-44228"}),
    )
    .await;
    assert_eq!(result["structuredContent"]["status"], "Pass", "{result}");

    let unsafe_model = HfArtifactInfo {
        kind: "model".into(),
        id: "acme/unsafe-pickle".into(),
        exists: true,
        fetch_attempted: true,
        license: Some("mit".into()),
        safetensors_present: true,
        unsafe_pickle_files: vec!["pytorch_model.bin".into()],
        ..Default::default()
    };
    cache
        .put(
            "hf:model:acme/unsafe-pickle",
            "huggingface",
            &serde_json::to_string(&unsafe_model).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(
        &engine,
        "oss_verify_model",
        json!({"id": "acme/unsafe-pickle", "kind": "model"}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["status"], "Warn", "{result}");

    let mut retracted = cached_paper("2401.12345", "Retracted Linked Paper");
    retracted.arxiv_id = Some("2401.12345".into());
    retracted.is_retracted = Some(true);
    retracted.retraction_notices = vec!["crossref: retraction".into()];
    put_paper(&cache, "2401.12345", &retracted);
    let linked_model = HfArtifactInfo {
        kind: "model".into(),
        id: "acme/linked-paper".into(),
        exists: true,
        fetch_attempted: true,
        license: Some("apache-2.0".into()),
        safetensors_present: true,
        arxiv_ids: vec!["2401.12345".into()],
        ..Default::default()
    };
    cache
        .put(
            "hf:model:acme/linked-paper",
            "huggingface",
            &serde_json::to_string(&linked_model).unwrap(),
            None,
            3600,
        )
        .unwrap();
    let result = call_tool(
        &engine,
        "oss_verify_model",
        json!({"id": "acme/linked-paper", "kind": "model"}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["status"], "Fail", "{result}");
    assert!(
        result["structuredContent"]["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "linked_paper_retracted"),
        "{result}"
    );
    let _ = ClinicalTrialInfo::default();
    let _ = RepoSummary::default();
}

#[test]
fn native_imozuru_audit_verifies_quotes_detects_ramps_extracts_refs_and_renders_sarif() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("sources")).unwrap();
    std::fs::write(
        root.join("map.md"),
        "# map: demo topic\n\ndoi:10.1234/topic.1 arXiv:2401.12345 NCT01234567 CVE-2024-12345 https://github.com/acme/project\n",
    )
    .unwrap();
    std::fs::write(
        root.join("sources/paper.txt"),
        "Title line\nThe intervention reduced error rates across all cohorts.\nThird line here.\n",
    )
    .unwrap();
    std::fs::write(root.join("sources/table.csv"), "value\n1\n2\n3\n4\n5\n").unwrap();
    std::fs::write(
        root.join("extracts.json"),
        json!({
            "title": "Demo",
            "question": "Does it work?",
            "stopped": "Test fixture",
            "claims": [{
                "claim": "effect exists",
                "status": "根拠あり",
                "quotes": [
                    {"file": "paper.txt", "line": 2, "text": "The intervention reduced error rates across all cohorts."},
                    {"file": "paper.txt", "line": 2, "text": "This sentence was tampered with."}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        root.join("digest.json"),
        json!({
            "title": "Demo",
            "question": "Does it work?",
            "stopped": "Test fixture",
            "levels": {
                "lv1": {
                    "summary": [{"text": "Heading", "quotes": [{"file": "paper.txt", "line": 1, "text": "Title line"}]}],
                    "terms": [],
                    "answers": [],
                    "quiz": []
                },
                "lv2": {"summary": [], "terms": [], "answers": [], "quiz": []},
                "lv3": {"summary": [], "terms": [], "answers": [], "quiz": []}
            },
            "people_places": []
        })
        .to_string(),
    )
    .unwrap();

    let report = audit_imozuru_dir(root).expect("audit topic");
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.quotes_checked, 3);
    assert_eq!(report.quotes_matched, 2);
    assert_eq!(report.quote_mismatches.len(), 1);
    let mismatch = &report.quote_mismatches[0];
    assert_eq!(mismatch.file, "paper.txt");
    assert_eq!(mismatch.line, 2);
    assert!(!mismatch.location.is_empty());
    assert_eq!(report.verdict, VerifyStatus::Fail);
    assert_eq!(report.recommended_action, "reject");

    let csv_report = report
        .source_reports
        .iter()
        .find(|source| source.source == "table.csv")
        .expect("csv source report");
    assert!(
        csv_report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "column_linear_ramp"),
        "{:?}",
        csv_report.findings
    );

    assert!(
        report
            .extracted_refs
            .dois
            .contains(&"10.1234/topic.1".to_owned())
    );
    assert!(
        report
            .extracted_refs
            .arxiv_ids
            .contains(&"2401.12345".to_owned())
    );
    assert!(
        report
            .extracted_refs
            .nct_ids
            .contains(&"NCT01234567".to_owned())
    );
    assert!(
        report
            .extracted_refs
            .cve_ids
            .contains(&"CVE-2024-12345".to_owned())
    );
    assert!(
        report
            .extracted_refs
            .github_slugs
            .contains(&"acme/project".to_owned())
    );

    let query = export_imozuru_query(&report, "demo topic", 2);
    assert_eq!(query["round"], 2);
    assert_eq!(query["by"], "mekiki");
    assert_eq!(query["method"], "mekiki");
    assert_eq!(query["query"], "demo topic");
    assert!(
        query["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["url"] == "https://doi.org/10.1234/topic.1"),
        "{query}"
    );

    let sarif = render_imozuru_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "mekiki-imozuru");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .any(|result| result["ruleId"] == "imozuru_quote_mismatch"),
        "{sarif}"
    );
    assert!(
        results
            .iter()
            .any(|result| result["ruleId"] == "column_linear_ramp"),
        "{sarif}"
    );
    assert_eq!(sarif["runs"][0]["properties"]["verdict"], "Fail");

    let sarif_path = root.join("audit.sarif");
    let output = Command::new(env!("CARGO_BIN_EXE_mekiki"))
        .args([
            "--privacy",
            "offline",
            "--json",
            "scrutinize",
            root.to_str().unwrap(),
            "--sarif",
            sarif_path.to_str().unwrap(),
        ])
        .env("MEKIKI_CACHE", root.join("cache.db"))
        .env_remove("MEKIKI_POLICY")
        .env_remove("MEKIKI_SEARCH_URL")
        .env_remove("MEKIKI_CRAWL_URL")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stdout: Value = serde_json::from_slice(&output.stdout).expect("json report");
    assert_eq!(stdout["quote_mismatches"].as_array().unwrap().len(), 1);
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(written["version"], "2.1.0");
}

#[test]
fn cli_setup_stack_and_doctor_json_expose_expected_fields() {
    let dir = tempfile::tempdir().unwrap();
    let base_env = |command: &mut Command| {
        command
            .env("MEKIKI_CACHE", dir.path().join("cache.db"))
            .env("XDG_CONFIG_HOME", dir.path())
            .env_remove("MEKIKI_POLICY")
            .env_remove("MEKIKI_SEARCH_URL")
            .env_remove("RUSTXNG_URL")
            .env_remove("SEARXNG_URL")
            .env_remove("MEKIKI_CRAWL_URL")
            .env_remove("RUSTCRAWL_URL")
            .env_remove("MEKIKI_PRIVACY");
    };

    let mut setup = Command::new(env!("CARGO_BIN_EXE_mekiki"));
    setup.args(["--json", "setup", "--stack"]);
    base_env(&mut setup);
    let out = setup.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let setup_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        setup_json["stack"]
            .as_str()
            .unwrap()
            .contains("export MEKIKI_SEARCH_URL=http://127.0.0.1:29483")
    );
    assert_eq!(
        setup_json["mcpServers"]["mekiki"]["env"]["MEKIKI_CRAWL_URL"],
        "http://127.0.0.1:8080"
    );

    let mut doctor = Command::new(env!("CARGO_BIN_EXE_mekiki"));
    doctor.args(["--privacy", "offline", "--json", "doctor"]);
    base_env(&mut doctor);
    let out = doctor.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let doctor_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        !doctor_json["kernel_backend"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "{doctor_json}"
    );
    assert_eq!(doctor_json["crawl_url_configured"], false);
    assert_eq!(doctor_json["search_url_configured"], false);
}
