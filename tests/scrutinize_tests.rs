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

/// An offline-friendly `mekiki` command isolated to `dir`.
fn mekiki(dir: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mekiki"));
    command
        .env("MEKIKI_CACHE", dir.join("cache.db"))
        .env("XDG_CONFIG_HOME", dir);
    for name in [
        "MEKIKI_POLICY",
        "MEKIKI_PRIVACY",
        "MEKIKI_SEARCH_URL",
        "RUSTXNG_URL",
        "SEARXNG_URL",
        "MEKIKI_CRAWL_URL",
        "RUSTCRAWL_URL",
    ] {
        command.env_remove(name);
    }
    command
}

fn run_with_stdin(mut command: Command, input: Vec<u8>) -> std::process::Output {
    use std::process::Stdio;

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // Written concurrently so bounded transport queues cannot deadlock the test.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    output
}

fn json_stdout(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
}

fn rule_ids(report: &Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect()
}

fn jats_table(headers: &[&str], row: &[&str]) -> String {
    let cells = |tag: &str, values: &[&str]| {
        values
            .iter()
            .map(|v| format!("<{tag}>{v}</{tag}>"))
            .collect::<String>()
    };
    format!(
        "<?xml version=\"1.0\"?><article><body><sec><p>Results are tabulated.</p>\
         <table-wrap><label>Table 1</label><table><thead><tr>{}</tr></thead>\
         <tbody><tr>{}</tr></tbody></table></table-wrap></sec></body></article>",
        cells("th", headers),
        cells("td", row),
    )
}

fn negative_mean_jats() -> String {
    jats_table(
        &["Variable", "Mean", "SD", "Min", "Max"],
        &["Change", "-5.2", "1.0", "-8", "-1"],
    )
}

#[test]
fn deeply_nested_pdf_arrays_do_not_abort_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let nest = "[".repeat(200_000);
    let content = format!("BT /F1 12 Tf {nest} TJ ET");
    let pdf = build_pdf(&[
        format!("<< /Type /Catalog /Pages 2 0 R /X {nest} >>").into_bytes(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_vec(),
        stream_object("", content.as_bytes()),
    ]);
    let path = dir.path().join("nested.pdf");
    std::fs::write(&path, pdf).unwrap();

    let output = mekiki(dir.path())
        .args(["--privacy", "offline", "--json", "scrutinize"])
        .arg(&path)
        .output()
        .unwrap();
    // A stack overflow would kill the process with no exit code at all.
    assert!(
        matches!(output.status.code(), Some(0 | 2)),
        "{:?}",
        output.status
    );
    assert!(json_stdout(&output)["verdict"].is_string());
}

#[test]
fn mcp_stdio_survives_hostile_input_and_classifies_requests() {
    let dir = tempfile::tempdir().unwrap();
    let mut lines = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"oss_scrutinize_artifact",
            "arguments":{"kind":"jats","content":negative_mean_jats()}}})
        .to_string(),
        "{}".to_owned(),
        json!({"jsonrpc":"2.0","id":2,"method":"no/such"}).to_string(),
        json!({"jsonrpc":"2.0","id":3}).to_string(),
        json!({"jsonrpc":"1.0","id":4,"method":"ping"}).to_string(),
        json!({"jsonrpc":"2.0","method":7}).to_string(),
        json!({"jsonrpc":"2.0","id":[1],"method":"ping"}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{
            "name":"oss_discover","arguments":{"query":"csv parser","privcy":"offline"}}})
        .to_string(),
    ];
    let checked = lines.len() - 1;
    lines.extend((100..300).map(|id| json!({"jsonrpc":"2.0","id":id,"method":"ping"}).to_string()));
    let mut command = mekiki(dir.path());
    command.args(["--privacy", "offline", "mcp"]);
    let output = run_with_stdin(command, (lines.join("\n") + "\n").into_bytes());
    assert!(output.status.success(), "{:?}", output.status);

    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), checked + 200);
    assert_eq!(replies[0]["result"]["isError"], false, "{}", replies[0]);
    let codes: Vec<(Value, i64)> = replies[1..checked]
        .iter()
        .map(|r| (r["id"].clone(), r["error"]["code"].as_i64().unwrap()))
        .collect();
    assert_eq!(
        codes,
        [
            (Value::Null, -32600),
            (json!(2), -32601),
            (json!(3), -32600),
            (json!(4), -32600),
            (Value::Null, -32600),
            (Value::Null, -32600),
            (json!(5), -32602),
        ]
    );
    let typo = replies[checked - 1]["error"]["message"].as_str().unwrap();
    assert!(typo.contains("privcy"), "{typo}");
    assert_eq!(replies.last().unwrap()["id"], 299);
}

#[tokio::test]
async fn mcp_tool_schemas_are_closed_and_reject_bad_arguments() {
    let engine = offline_engine();
    let list = handle_request(
        &engine,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await
    .unwrap();
    for tool in list["result"]["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
    for arguments in [json!({"id":"CVE-2021-44228","mode":"verify"}), json!(["x"])] {
        let response = handle_request(
            &engine,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
                   "params":{"name":"oss_verify_advisory","arguments":arguments}}),
        )
        .await
        .unwrap();
        assert_eq!(response["error"]["code"], -32602, "{response}");
    }
}

#[tokio::test]
async fn mcp_inline_image_jats_and_encrypted_pdf_dispatch() {
    let engine = offline_engine();

    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbImage::from_fn(96, 96, |x, y| {
        image::Rgb([
            (x * 7 % 256) as u8,
            (y * 11 % 256) as u8,
            (x * y % 256) as u8,
        ])
    })
    .write_to(&mut png, image::ImageFormat::Png)
    .unwrap();
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind":"image_base64","content":base64_encode(&png.into_inner())}),
    )
    .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["artifact_kind"], "image");

    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind":"jats","content":negative_mean_jats()}),
    )
    .await;
    let report = &result["structuredContent"];
    assert_eq!(report["artifact_kind"], "jats", "{result}");
    assert!(!rule_ids(report).contains(&"jats_incomplete"), "{result}");

    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind":"jats","content":"<results>ok</results>"}),
    )
    .await;
    assert_eq!(result["isError"], true, "{result}");

    let encrypted = b"%PDF-1.7\n1 0 obj<</Type/Catalog/Encrypt 9 0 R>>endobj\n%%EOF";
    let result = call_tool(
        &engine,
        "oss_scrutinize_artifact",
        json!({"kind":"pdf_base64","content":base64_encode(encrypted)}),
    )
    .await;
    let report = &result["structuredContent"];
    assert!(
        rule_ids(report).contains(&"pdf_encrypted_unexamined"),
        "{result}"
    );
    assert_eq!(report["verdict"], "Warn");
}

#[test]
fn cli_routes_only_articles_to_jats() {
    let dir = tempfile::tempdir().unwrap();
    let run = |name: &str, body: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, body).unwrap();
        mekiki(dir.path())
            .args(["--privacy", "offline", "--json", "scrutinize"])
            .arg(&path)
            .output()
            .unwrap()
    };

    let output = run(
        "results.xml",
        "<results>OR = 2.50 (95% CI 3.10-4.20)</results>",
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(report["artifact_kind"], "text", "{report}");
    assert_eq!(report["verdict"], "Fail");

    let report = json_stdout(&run("paper.nxml", &negative_mean_jats()));
    assert_eq!(report["artifact_kind"], "jats", "{report}");
}

#[test]
fn cli_directory_scrutiny_returns_a_corpus_report() {
    let dir = tempfile::tempdir().unwrap();
    let corpus = dir.path().join("corpus");
    std::fs::create_dir(&corpus).unwrap();
    std::fs::write(corpus.join("a.txt"), "A short methods note.").unwrap();
    std::fs::write(corpus.join("b.csv"), "a,b\n1.3,4.2\n2.9,7.4\n").unwrap();
    let output = mekiki(dir.path())
        .args(["--privacy", "offline", "--json", "scrutinize"])
        .arg(&corpus)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = json_stdout(&output);
    assert_eq!(report["files_examined"], 2, "{report}");
    assert_eq!(report["files"].as_array().unwrap().len(), 2);
    assert_eq!(report["cross_file"]["artifact_kind"], "corpus");
}

#[test]
fn cli_gencode_reference_checks_reagent_targets() {
    const FORWARD: &str = "ACTGGACTTAACGTACGATC";
    const REVERSE: &str = "AGCAAAGGCTATGGCACGTT";
    const REVERSE_COMPLEMENT: &str = "AACGTGCCATAGCCTTTGCT";
    let dir = tempfile::tempdir().unwrap();
    let article = dir.path().join("paper.xml");
    std::fs::write(
        &article,
        jats_table(
            &["Gene", "Forward primer", "Reverse primer"],
            &["TP53", FORWARD, REVERSE],
        ),
    )
    .unwrap();
    let filler = "C".repeat(80);
    let reference = dir.path().join("transcripts.fa");
    std::fs::write(
        &reference,
        format!(
            ">t1|g|||t1|TP53|\n{filler}\n>t2|g|||t2|GAPDH|\n{FORWARD}{filler}{REVERSE_COMPLEMENT}\n"
        ),
    )
    .unwrap();
    let output = mekiki(dir.path())
        .args(["--privacy", "offline", "--json", "scrutinize"])
        .arg(&article)
        .arg("--gencode")
        .arg(&reference)
        .output()
        .unwrap();
    let report = json_stdout(&output);
    assert!(
        rule_ids(&report).contains(&"reagent_targets_other_gene"),
        "{report}"
    );
}

#[test]
fn cli_hook_json_always_emits_a_decision() {
    let dir = tempfile::tempdir().unwrap();
    let mut command = mekiki(dir.path());
    command.args([
        "--privacy",
        "offline",
        "--json",
        "hook",
        "--command",
        "echo hello",
    ]);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let decision = json_stdout(&output);
    assert_eq!(decision["allowed"], true);
    assert_eq!(decision["blocked"], json!([]));

    for input in [
        r#"{"tool_name":"Read","tool_input":{"command":"npm install x"}}"#,
        "{",
    ] {
        let mut command = mekiki(dir.path());
        command.args(["--privacy", "offline", "--json", "hook"]);
        let output = run_with_stdin(command, input.as_bytes().to_vec());
        assert_eq!(json_stdout(&output)["allowed"], true, "{input}");
    }

    let output = mekiki(dir.path())
        .args(["--privacy", "offline", "--json", "hook", "--command"])
        .arg("pip install requests AKIA1234567890ABCDEF")
        .output()
        .unwrap();
    let decision = json_stdout(&output);
    let rejected = decision["checked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["risk_flags"] == json!(["target_invalid"]))
        .unwrap_or_else(|| panic!("{decision}"));
    assert_eq!(rejected["checks"][0]["name"], "validation");
    assert_eq!(rejected["checks"][0]["status"], "Fail");
}

#[test]
fn cli_hook_setup_failures_deny_with_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("broken.toml");
    std::fs::write(&policy, "not = [valid").unwrap();
    let hook = |extra: &[&str], privacy: Option<&str>| {
        let mut command = mekiki(dir.path());
        command.args(extra).args(["--command", "echo hello"]);
        if let Some(privacy) = privacy {
            command.env("MEKIKI_PRIVACY", privacy);
        }
        command.output().unwrap()
    };

    let output = hook(&["hook"], Some("ofline"));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown privacy profile"));

    let output = hook(&["--json", "hook"], Some("ofline"));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(json_stdout(&output)["allowed"], false);

    let output = hook(&["hook", "--format", "claude-code"], Some("ofline"));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        json_stdout(&output)["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert!(!output.stderr.is_empty());

    let policy = policy.to_str().unwrap();
    let output = hook(&["--policy", policy, "hook"], None);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn cli_hook_reads_requirements_from_the_command_working_directory() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(project.join("sub")).unwrap();
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(project.join("sub/requirements.txt"), "reqeusts==1.0\n").unwrap();

    let hook = |payload: Value, fail_closed: bool| {
        let mut command = mekiki(dir.path());
        command
            .current_dir(&elsewhere)
            .args(["--privacy", "offline", "hook"]);
        if fail_closed {
            command.arg("--fail-closed");
        }
        run_with_stdin(command, payload.to_string().into_bytes())
    };
    let payload = |cwd: &std::path::Path, input: Value| json!({"tool_name":"Bash","cwd":cwd,"tool_input":input});

    for request in [
        payload(
            &project,
            json!({"command":"cd sub && pip install -r requirements.txt"}),
        ),
        payload(
            &project,
            json!({"command":"pip install -r requirements.txt","workdir":"sub"}),
        ),
    ] {
        let output = hook(request, false);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("reqeusts"));
    }

    let missing = payload(
        &project,
        json!({"command":"pip install -r requirements.txt"}),
    );
    let output = hook(missing.clone(), false);
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not found"));
    let output = hook(missing, true);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn cli_audit_fail_on_gates_the_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let audit = |package: &str, extra: &[&str]| {
        let path = dir.path().join("requirements.txt");
        std::fs::write(&path, format!("{package}==1.0\n")).unwrap();
        mekiki(dir.path())
            .args(["--privacy", "offline", "--json", "audit"])
            .arg(&path)
            .args(extra)
            .output()
            .unwrap()
    };

    // A cached registry 404 is the offline route to a Fail verdict.
    let missing = mekiki::clients::registries::RegistryInfo {
        ecosystem: "pypi".into(),
        package: "ghost-package".into(),
        exists: false,
        fetch_attempted: true,
        ..Default::default()
    };
    Cache::open(dir.path().join("cache.db"))
        .unwrap()
        .put(
            "registry-version:pypi:ghost-package@1.0",
            "registry",
            &serde_json::to_string(&missing).unwrap(),
            None,
            3600,
        )
        .unwrap();

    let output = audit("ghost-package", &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(json_stdout(&output)["failed"], 1);
    for level in ["fail", "warn"] {
        let output = audit("ghost-package", &["--fail-on", level]);
        assert_eq!(output.status.code(), Some(1), "{level}: {output:?}");
    }

    let output = audit("requests", &["--fail-on", "fail"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(json_stdout(&output)["warned"], 1);
    let output = audit("requests", &["--fail-on", "warn"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

#[test]
fn cli_imozuru_reports_skipped_and_pmid_cross_checks() {
    let dir = tempfile::tempdir().unwrap();
    let topic = dir.path().join("topic");
    std::fs::create_dir_all(topic.join("sources")).unwrap();
    std::fs::write(topic.join("map.md"), "# map\n\nPMID: 33301246\n").unwrap();
    std::fs::write(topic.join("sources/note.txt"), "A plain note.\n").unwrap();
    let cache = Cache::open(dir.path().join("cache.db")).unwrap();
    put_paper(
        &cache,
        "pmid:33301246",
        &cached_paper("pmid:33301246", "Trial"),
    );
    drop(cache);
    let audit = |privacy: &str| {
        let output = mekiki(dir.path())
            .args(["--privacy", privacy, "--json", "scrutinize"])
            .arg(&topic)
            .output()
            .unwrap();
        json_stdout(&output)
    };

    let report = audit("offline");
    assert_eq!(report["verified_papers"], json!([]), "{report}");
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("offline")),
        "{report}"
    );

    // The cache hit keeps this online-profile run off the network.
    let report = audit("standard");
    assert_eq!(
        report["verified_papers"][0]["target"], "pmid:33301246",
        "{report}"
    );
}

const DAEMON_TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct Daemon {
    addr: std::net::SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    stopped: std::sync::mpsc::Receiver<()>,
}

fn start_daemon(header_timeout: std::time::Duration, body_timeout: std::time::Duration) -> Daemon {
    use mekiki::mcp::http::{DaemonState, build_router, serve};

    let (ready, addr) = std::sync::mpsc::channel();
    let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (done, stopped) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut state =
                DaemonState::new(offline_engine(), DAEMON_TOKEN.to_owned(), addr.port());
            state.body_timeout = body_timeout;
            let router = build_router(Arc::new(state));
            ready.send(addr).unwrap();
            let shutdown = async move {
                let _ = stop_rx.await;
            };
            let grace = std::time::Duration::from_millis(300);
            serve(listener, router, header_timeout, grace, shutdown)
                .await
                .unwrap();
            done.send(()).unwrap();
        });
    });
    Daemon {
        addr: addr.recv().unwrap(),
        stop,
        stopped,
    }
}

impl Daemon {
    fn send(&self, bytes: &[u8]) -> std::net::TcpStream {
        let mut stream = std::net::TcpStream::connect(self.addr).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        stream.write_all(bytes).unwrap();
        stream
    }

    /// Sends `bytes` and returns everything received until the server closes.
    fn exchange(&self, bytes: &[u8]) -> String {
        use std::io::Read as _;

        let mut reply = Vec::new();
        if let Err(e) = self.send(bytes).read_to_end(&mut reply) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}");
        }
        String::from_utf8_lossy(&reply).into_owned()
    }

    /// Request head for `POST /mcp` announcing a body of `length` bytes.
    fn head(&self, auth: bool, length: usize) -> String {
        let auth = if auth {
            format!("Authorization: Bearer {DAEMON_TOKEN}\r\n")
        } else {
            String::new()
        };
        format!(
            "POST /mcp HTTP/1.1\r\nHost: {}\r\n{auth}Content-Length: {length}\r\n\r\n",
            self.addr
        )
    }

    fn ping(&self) -> String {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        self.exchange((self.head(true, body.len()) + body).as_bytes())
    }
}

#[test]
fn http_daemon_rejects_bad_hosts_and_unauthenticated_bodies() {
    let long = std::time::Duration::from_secs(60);
    let daemon = start_daemon(long, long);
    let port = daemon.addr.port();
    let health = |host: &str| {
        daemon.exchange(format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
    };
    assert!(health(&format!("[::1]:{port}")).starts_with("HTTP/1.1 200"));
    for host in ["[::1]evil.com".to_owned(), format!("[::1].evil.com:{port}")] {
        let reply = health(&host);
        assert!(reply.starts_with("HTTP/1.1 403"), "{host}: {reply}");
    }

    // No body is ever sent, so a reply proves auth precedes buffering it.
    let reply = daemon.exchange(daemon.head(false, 1_000_000).as_bytes());
    assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
    assert!(reply.contains("connection: close"), "{reply}");
    assert!(daemon.ping().starts_with("HTTP/1.1 200"));
}

#[test]
fn http_daemon_bounds_slow_and_excess_requests() {
    let short = std::time::Duration::from_millis(300);
    let long = std::time::Duration::from_secs(60);

    let daemon = start_daemon(short, long);
    // Idle, partial-head, and HTTP/2 clients are all disconnected.
    for bytes in [
        &b""[..],
        b"POST /mcp HTTP/1.1\r\nHost: 127",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    ] {
        assert!(!daemon.exchange(bytes).starts_with("HTTP/1.1 200"));
    }
    assert!(daemon.ping().starts_with("HTTP/1.1 200"));

    let daemon = start_daemon(long, short);
    let reply = daemon.exchange(daemon.head(true, 10).as_bytes());
    assert!(reply.starts_with("HTTP/1.1 408"), "{reply}");

    let daemon = start_daemon(long, long);
    let head = daemon.head(true, 10);
    let mut stalled: Vec<_> = (0..64).map(|_| daemon.send(head.as_bytes())).collect();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !daemon.ping().starts_with("HTTP/1.1 503") {
        assert!(std::time::Instant::now() < deadline, "never saturated");
        // A probe may have held a permit that a stalled request then missed.
        stalled.push(daemon.send(head.as_bytes()));
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn http_daemon_shutdown_abandons_stalled_connections() {
    let long = std::time::Duration::from_secs(60);
    let daemon = start_daemon(long, long);
    let _stalled = daemon.send(daemon.head(true, 10).as_bytes());
    assert!(daemon.ping().starts_with("HTTP/1.1 200"));
    daemon.stop.send(()).unwrap();
    daemon
        .stopped
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("shutdown must not wait for the stalled body");
}

#[cfg(unix)]
#[test]
fn daemon_token_must_be_long_and_private() {
    use mekiki::mcp::http::load_or_create_token;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("daemon.token");
    let write = |content: &str, mode: u32| {
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    };

    for content in ["short", "two words that together exceed thirty two"] {
        write(content, 0o600);
        let error = load_or_create_token(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }

    write(DAEMON_TOKEN, 0o600);
    assert_eq!(load_or_create_token(&path).unwrap(), DAEMON_TOKEN);

    write(DAEMON_TOKEN, 0o644);
    let rotated = load_or_create_token(&path).unwrap();
    assert_ne!(rotated, DAEMON_TOKEN);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), rotated);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn mcp_rejects_out_of_bounds_skill_paths_and_audit_arguments() {
    let engine = offline_engine();
    let text = |result: &Value| {
        assert_eq!(result["isError"], true, "{result}");
        result["content"][0]["text"].as_str().unwrap().to_owned()
    };

    let path = format!("{}x", ".a/".repeat(20_000));
    let files = json!({"files": [{"path": path, "content": "y"}]});
    let result = call_tool(&engine, "oss_scan_skill", files).await;
    assert!(text(&result).contains("limit of 512 bytes"));

    let package = json!({"ecosystem": "npm", "package": "lodash"});
    let too_many = json!({"packages": vec![package.clone(); 101]});
    let result = call_tool(&engine, "oss_audit", too_many).await;
    assert!(text(&result).contains("at most 100"));
    for limit in [json!(0), json!(101), json!("5")] {
        let arguments = json!({"packages": [package.clone()], "limit": limit});
        let result = call_tool(&engine, "oss_audit", arguments).await;
        assert!(text(&result).contains("limit must be 1 to 100"), "{limit}");
    }
}

#[test]
fn cli_audit_fail_on_counts_unverified_sources_as_warnings() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("package.json");
    std::fs::write(&manifest, r#"{"dependencies":{"local":"file:../local"}}"#).unwrap();
    for (level, code) in [("fail", 0), ("warn", 1)] {
        let out = Command::new(env!("CARGO_BIN_EXE_mekiki"))
            .args(["--privacy", "offline", "--json", "audit"])
            .arg(&manifest)
            .args(["--fail-on", level])
            .env("MEKIKI_CACHE", dir.path().join("cache.db"))
            .env("XDG_CONFIG_HOME", dir.path())
            .env_remove("MEKIKI_POLICY")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{level}: {out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            (&report["failed"], &report["warned"]),
            (&json!(0), &json!(1))
        );
    }
}

#[test]
fn json_manifests_keep_file_order_under_a_limit() {
    for (name, content, expected) in [
        (
            "package.json",
            r#"{"devDependencies":[],"dependencies":{"zz":"1.0.0","aa":"1.0.0"}}"#,
            "zz",
        ),
        (
            "composer.json",
            r#"{"require":{"zz/zz":"1.0.0","aa/aa":"1.0.0"}}"#,
            "zz/zz",
        ),
    ] {
        let targets = mekiki::audit::parse_manifest_with_limit(name, content, 1).unwrap();
        let names: Vec<_> = targets.iter().map(|t| t.package.as_str()).collect();
        assert_eq!(names, [expected], "{name}");
    }
}
