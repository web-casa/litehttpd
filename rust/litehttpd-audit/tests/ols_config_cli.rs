use std::env;
use std::fs;
use std::process::Command;

#[test]
fn cli_ols_config_strict_exit_codes_and_formats() {
    let bin = env!("CARGO_BIN_EXE_litehttpd-audit");
    let dir = env::temp_dir().join(format!("lht_audit_cli_ols_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("conf")).unwrap();
    let conf = dir.join("conf").join("httpd_config.conf");

    // Warning + Uncertain only (0 errors) -> --strict must exit 0.
    fs::write(
        &conf,
        "extprocessor lsphp {\n  type lsapi\n  persistConn 1\n  backlog 200\n}\n",
    )
    .unwrap();
    let out0 = Command::new(bin)
        .args([
            "--ols-config",
            &conf.to_string_lossy(),
            "--json",
            "--strict",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out0.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out0.stdout),
        String::from_utf8_lossy(&out0.stderr)
    );
    let s0 = String::from_utf8_lossy(&out0.stdout);
    assert!(s0.contains("\"tool\":\"litehttpd-audit\""));
    assert!(s0.contains("\"mode\":\"ols-config\""));
    assert!(s0.contains("\"errors\":0"));
    assert!(s0.contains("\"warnings\":2"));
    assert!(s0.contains("\"uncertain\":1"));

    // Confirmed LHT-OLS-001 error -> --strict exits 2, non-strict exits 0.
    fs::write(
        &conf,
        "httpdWorkers 2\nmodule litehttpd_htaccess { ls_enabled 1 }\nextprocessor lsphp {\n  type lsapi\n  persistConn 1\n  maxConns 10\n  env PHP_LSAPI_CHILDREN=10\n}\n",
    )
    .unwrap();
    let out2 = Command::new(bin)
        .args(["--ols-config", &conf.to_string_lossy(), "--strict"])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out2.stdout).contains("[ERROR]"));

    let out_nonstrict = Command::new(bin)
        .args(["--ols-config", &conf.to_string_lossy(), "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(out_nonstrict.status.code(), Some(0));
    let sarif = String::from_utf8_lossy(&out_nonstrict.stdout);
    assert!(sarif.contains("\"version\":\"2.1.0\""));
    assert!(sarif.contains("\"ruleId\":\"LHT-OLS-001\""));

    // Missing file -> exits 1.
    let out1 = Command::new(bin)
        .args([
            "--ols-config",
            &dir.join("conf/nope.conf").to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(1));

    // Existing .htaccess mode stays intact.
    let ht = dir.join(".htaccess");
    fs::write(&ht, "RewriteEngine On\n").unwrap();
    let out_ht = Command::new(bin)
        .args(["--json", &ht.to_string_lossy()])
        .output()
        .unwrap();
    assert_eq!(out_ht.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_ht.stdout).contains("\"supported\":1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_ols_config_with_server_root_stages_and_confines() {
    let bin = env!("CARGO_BIN_EXE_litehttpd-audit");
    let pid = std::process::id();
    let fake_lsws = env::temp_dir().join(format!("lht_audit_cli_sr_lsws_{}", pid));
    let stage = env::temp_dir().join(format!("lht_audit_cli_sr_stage_{}", pid));
    let _ = fs::remove_dir_all(&fake_lsws);
    let _ = fs::remove_dir_all(&stage);

    let demo_dir = fake_lsws.join("conf/vhosts/demo");
    let example_dir = fake_lsws.join("conf/vhosts/Example");
    let demo_doc = fake_lsws.join("sites/demo");
    let example_doc = fake_lsws.join("Example/html");
    fs::create_dir_all(&demo_dir).unwrap();
    fs::create_dir_all(&example_dir).unwrap();
    fs::create_dir_all(&demo_doc).unwrap();
    fs::create_dir_all(&example_doc).unwrap();
    fs::create_dir_all(&stage).unwrap();

    fs::write(
        demo_dir.join("vhconf.conf"),
        format!(
            "docRoot {}\nrewrite {{\n  enable 1\n  allowOverride 255\n  autoLoadHtaccess 0\n}}\n",
            demo_doc.display()
        ),
    )
    .unwrap();
    fs::write(
        example_dir.join("vhconf.conf"),
        format!(
            "docRoot {}\nrewrite {{\n  enable 1\n  allowOverride 255\n  autoLoadHtaccess 0\n}}\n",
            example_doc.display()
        ),
    )
    .unwrap();

    let staged_conf = stage.join("httpd_config.conf");
    fs::write(
        &staged_conf,
        r#"
module litehttpd_htaccess {
    ls_enabled 1
}
virtualhost demo {
    configFile $SERVER_ROOT/conf/vhosts/demo/vhconf.conf
}
virtualhost Example {
    configFile conf/vhosts/Example/vhconf.conf
}
"#,
    )
    .unwrap();

    let ok = Command::new(bin)
        .args([
            "--ols-config",
            &staged_conf.to_string_lossy(),
            "--server-root",
            &fake_lsws.to_string_lossy(),
            "--json",
            "--strict",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let out_json = String::from_utf8_lossy(&ok.stdout);
    assert!(
        out_json.contains("\"files_scanned\":3"),
        "stdout={}",
        out_json
    );
    assert!(out_json.contains("\"errors\":0"), "stdout={}", out_json);

    // Escape attempt via configFile /etc/passwd must fail closed (exit 1).
    let esc_passwd = stage.join("esc_passwd.conf");
    fs::write(
        &esc_passwd,
        "virtualhost esc {\n  configFile /etc/passwd\n}\n",
    )
    .unwrap();
    let bad1 = Command::new(bin)
        .args([
            "--ols-config",
            &esc_passwd.to_string_lossy(),
            "--server-root",
            &fake_lsws.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad1.status.code(), Some(1));

    // Escape attempt via relative include traversal must fail closed (exit 1).
    let esc_inc = stage.join("esc_inc.conf");
    fs::write(&esc_inc, "include ../../outside.conf\n").unwrap();
    let bad2 = Command::new(bin)
        .args([
            "--ols-config",
            &esc_inc.to_string_lossy(),
            "--server-root",
            &fake_lsws.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad2.status.code(), Some(1));

    // Non-directory --server-root must fail closed (exit 1).
    let bad3 = Command::new(bin)
        .args([
            "--ols-config",
            &staged_conf.to_string_lossy(),
            "--server-root",
            &staged_conf.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad3.status.code(), Some(1));

    // Missing --server-root argument must fail closed (exit 1).
    let bad4 = Command::new(bin)
        .args([
            "--ols-config",
            &staged_conf.to_string_lossy(),
            "--server-root",
        ])
        .output()
        .unwrap();
    assert_eq!(bad4.status.code(), Some(1));

    let _ = fs::remove_dir_all(&fake_lsws);
    let _ = fs::remove_dir_all(&stage);
}
