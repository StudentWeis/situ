use anyhow::Result;
use serde_json::{Value, json};
use situ_lua::{Claim, ClaimKind, Context, Method, RuntimePath};
use situ_pack::{Cache, Lockfile, tree_digest};
use std::{fs, path::Path};

fn load(repo: &Path) -> Result<RuntimePath> {
    RuntimePath::load(
        repo,
        Some(&tree_digest(&repo.join("lua"))?),
        &Cache::new(&repo.join("unused")),
        &Lockfile::default(),
        &Default::default(),
    )
}
#[test]
fn snapshot_scope_phase_and_durable_checkpoint() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let module = repo.join("lua/demo");
    fs::create_dir_all(&module)?;
    fs::write(module.join("util.lua"), "return {version=54}")?;
    fs::write(
        module.join("init.lua"),
        r#"
        local util = require("demo.util")
        return {config=situ.effector({
          summary="fixture", claims={{kind="file",param="target"}}, params_schema={type="object"},
          inspect=function(req)
            assert(not io and not os and not debug and not package and not loadfile and not dofile)
            assert(not situ.fs.write_atomic and not situ.state)
            return {version=util.version,status="pending",empty=situ.empty_array(),tag=situ.typed("int",54)}
          end,
          apply=function(req)
            situ.fs.write_atomic(req.path,"ready")
            situ.state.checkpoint({step="published"})
            return {committed=true, settled=true,receipt={content=situ.fs.read(req.path)}}
          end
        })}
    "#,
    )?;
    let host = load(repo)?;
    let digest = tree_digest(&repo.join("lua"))?;
    fs::write(module.join("util.lua"), "return {version=55}")?;
    assert!(
        RuntimePath::load(
            repo,
            Some(&digest),
            &Cache::new(repo),
            &Lockfile::default(),
            &Default::default()
        )
        .is_err()
    );
    let target = repo.join("target");
    let ctx = Context {
        isolated_roots: Some(vec![repo.into()]),
        claims: vec![Claim::resolve(
            ClaimKind::File,
            &target,
            Some(&[repo.into()]),
        )?],
        ..Default::default()
    };
    let probe = host.call("demo.config", Method::Inspect, &Value::Null, &ctx, None)?;
    assert_eq!(
        probe,
        json!({"status":"pending","version":54,"empty":[],"tag":{"type":"int","value":54}})
    );
    let desc = host.call("demo.config", Method::Describe, &Value::Null, &ctx, None)?;
    assert_eq!(desc["claims"], json!([{"kind":"file","param":"target"}]));
    assert!(desc.get("apply").is_none());
    let mut saved = None;
    let mut cb = |r| {
        saved = Some(r);
        Ok(())
    };
    let output = host.call(
        "demo.config",
        Method::Apply,
        &json!({"path":target}),
        &ctx,
        Some(&mut cb),
    )?;
    assert_eq!(output["receipt"]["content"], "ready");
    assert_eq!(fs::read(target)?, b"ready");
    assert_eq!(saved, Some(json!({"step":"published"})));
    let other = repo.join("not-claimed");
    assert!(
        host.call(
            "demo.config",
            Method::Apply,
            &json!({"path":other}),
            &ctx,
            None
        )
        .is_err()
    );
    assert!(!other.exists());
    Ok(())
}
#[cfg(unix)]
#[test]
fn authorized_health_check_passes_stdin_through_supervised_process() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let module = repo.join("lua/io_check");
    fs::create_dir_all(&module)?;
    fs::write(module.join("init.lua"), "return {}")?;
    fs::write(
        module.join("health.lua"),
        r#"return function(req)
        local out=situ.system({"/bin/cat"},{stdin=situ.json.encode({tool="fixture"}),timeout=10000})
        assert(out.code==0)
        return situ.health.ok(situ.json.decode(out.stdout).tool)
    end"#,
    )?;
    let host = load(repo)?;
    let value = host.call(
        "io_check",
        Method::Health,
        &Value::Null,
        &Context {
            runner: Some(&situ_lua::NativeRunner),
            ..Default::default()
        },
        None,
    )?;
    assert_eq!(value, json!({"level":"ok","message":"fixture"}));
    Ok(())
}
#[test]
fn isolated_probe_does_not_dispatch_even_with_an_authorized_runner() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let module = repo.join("lua/tool");
    fs::create_dir_all(&module)?;
    fs::write(
        module.join("init.lua"),
        r#"return {inspect=function() return situ.system({"unused"}) end}"#,
    )?;
    let ctx = Context {
        isolated_roots: Some(vec![repo.into()]),
        runner: Some(&situ_lua::NativeRunner),
        ..Default::default()
    };
    let err = load(repo)?
        .call("tool", Method::Inspect, &Value::Null, &ctx, None)
        .unwrap_err();
    assert!(err.to_string().contains("E_ISOLATED_EXEC"));
    Ok(())
}
#[cfg(unix)]
#[test]
fn isolated_tree_claim_does_not_enter_a_linked_directory() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let target = tmp.path().join("target");
    fs::create_dir(&home)?;
    fs::create_dir(&target)?;
    let link = home.join("dir");
    std::os::unix::fs::symlink(&target, &link)?;
    assert!(Claim::resolve(ClaimKind::Tree, &link, Some(std::slice::from_ref(&home))).is_err());
    assert_eq!(
        Claim::resolve(ClaimKind::Tree, &link, None)?.path(),
        target.canonicalize()?
    );
    assert_eq!(
        Claim::resolve(ClaimKind::Link, &link, Some(std::slice::from_ref(&home)))?.path(),
        home.canonicalize()?.join("dir")
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_walk_follows_the_explicit_root_but_not_nested_links() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let module = repo.join("lua/walker");
    let tree = repo.join("tree");
    let outside = repo.join("outside");
    let alias = repo.join("alias");
    fs::create_dir_all(&module)?;
    fs::create_dir(&tree)?;
    fs::create_dir(&outside)?;
    fs::write(tree.join("z.txt"), "")?;
    fs::write(tree.join("a.txt"), "")?;
    fs::write(outside.join("outside.txt"), "")?;
    std::os::unix::fs::symlink(&tree, &alias)?;
    std::os::unix::fs::symlink(&outside, tree.join("nested"))?;
    fs::write(
        module.join("init.lua"),
        r#"return {inspect=function(req)
            local ok = pcall(situ.fs.glob, req.root .. "/missing", "*.txt")
            return {
                found=situ.fs.find(req.root, "a.txt"),
                glob=situ.fs.glob(req.root, "**/*.txt"),
                followed=situ.fs.find(req.root, "outside.txt") ~= nil,
                missing_error=not ok,
            }
        end}"#,
    )?;
    let result = load(repo)?.call(
        "walker",
        Method::Inspect,
        &json!({"root": alias}),
        &Context::default(),
        None,
    )?;
    assert_eq!(
        result,
        json!({
            "found": alias.join("a.txt"),
            "glob": [alias.join("a.txt"), alias.join("z.txt")],
            "followed": false,
            "missing_error": true,
        }),
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn shallow_lua_glob_skips_unreadable_nested_directories() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreMode(std::path::PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let module = repo.join("lua/shallow");
    let tree = repo.join("tree");
    let blocked = tree.join("blocked");
    fs::create_dir_all(&module)?;
    fs::create_dir_all(&blocked)?;
    fs::write(tree.join("top.txt"), "")?;
    fs::write(blocked.join("deep.txt"), "")?;
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000))?;
    let _guard = RestoreMode(blocked);
    fs::write(
        module.join("init.lua"),
        r#"return {inspect=function(req)
            return {glob=situ.fs.glob(req.root, "*.txt")}
        end}"#,
    )?;
    let result = load(repo)?.call(
        "shallow",
        Method::Inspect,
        &json!({"root": tree}),
        &Context::default(),
        None,
    )?;
    assert_eq!(result, json!({"glob": [tree.join("top.txt")]}));
    Ok(())
}

#[test]
fn pcall_catches_codec_errors_but_never_bypasses_instruction_limit() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    let module = repo.join("lua/safe");
    fs::create_dir_all(&module)?;
    fs::write(
        module.join("init.lua"),
        r#"return {
          catch_err = {
            inspect = function()
              local ok, err = pcall(function() return situ.json.decode("{bad") end)
              assert(not ok and type(err) == "string")
              local ok2, val = xpcall(function() error("boom") end, function(e) return "handled:"..e end)
              assert(not ok2 and val:find("handled:"))
              return { status = "ok" }
            end
          },
          infinite = {
            inspect = function()
              while true do
                pcall(function() while true do end end)
              end
            end
          }
        }"#,
    )?;
    let host = load(repo)?;
    let ctx = Context::default();
    let res = host.call("safe.catch_err", Method::Inspect, &Value::Null, &ctx, None)?;
    assert_eq!(res["status"], "ok");
    let err = host
        .call("safe.infinite", Method::Inspect, &Value::Null, &ctx, None)
        .unwrap_err();
    assert!(err.to_string().contains("Lua instruction limit"), "{err}");
    Ok(())
}

#[test]
fn with_lock_enforces_claims_contention_and_releases_on_error() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().canonicalize()?;
    let module = repo.join("lua/locker");
    fs::create_dir_all(&module)?;
    fs::write(
        module.join("init.lua"),
        r#"return {
          inspect = function()
            assert(not situ.fs.with_lock)
            return { status = "pending" }
          end,
          apply = function(req)
            if req.mode == "create_and_write" then
              local out = situ.fs.with_lock(req.lock, { create = true }, function()
                -- Re-entering the same lock while held must fail with contention.
                local nested_ok = pcall(function()
                  situ.fs.with_lock(req.lock, function() end)
                end)
                assert(not nested_ok)
                situ.fs.write_atomic(req.target, "locked-write")
                return "done"
              end)
              return { committed = true, settled = true, receipt = { value = out } }
            elseif req.mode == "error_releases" then
              local ok = pcall(function()
                situ.fs.with_lock(req.lock, function()
                  error("fail-inside-lock")
                end)
              end)
              assert(not ok)
              -- Lock must have been released after the callback error.
              local after = situ.fs.with_lock(req.lock, function() return "reacquired" end)
              return { committed = true, settled = true, receipt = { value = after } }
            else
              situ.fs.with_lock(req.lock, function() end)
              return { committed = true, settled = true, receipt = {} }
            end
          end
        }"#,
    )?;
    let host = load(&repo)?;
    let target = repo.join("config.json");
    let lock = repo.join("config.json.lock");
    let unclaimed = repo.join("unclaimed.lock");
    let ctx = Context {
        isolated_roots: Some(vec![repo.clone()]),
        claims: vec![
            Claim::resolve(ClaimKind::File, &target, Some(std::slice::from_ref(&repo)))?,
            Claim::resolve(ClaimKind::File, &lock, Some(std::slice::from_ref(&repo)))?,
        ],
        ..Default::default()
    };

    host.call("locker", Method::Inspect, &Value::Null, &ctx, None)?;

    let res = host.call(
        "locker",
        Method::Apply,
        &json!({"mode": "create_and_write", "target": target, "lock": lock}),
        &ctx,
        None,
    )?;
    assert_eq!(res["receipt"]["value"], "done");
    assert_eq!(fs::read_to_string(&target)?, "locked-write");
    assert!(lock.is_file());

    let res2 = host.call(
        "locker",
        Method::Apply,
        &json!({"mode": "error_releases", "target": target, "lock": lock}),
        &ctx,
        None,
    )?;
    assert_eq!(res2["receipt"]["value"], "reacquired");

    // External holder blocks with_lock.
    let external = fs::OpenOptions::new().read(true).write(true).open(&lock)?;
    external.try_lock()?;
    let busy = host
        .call(
            "locker",
            Method::Apply,
            &json!({"mode": "simple", "lock": lock}),
            &ctx,
            None,
        )
        .unwrap_err();
    assert!(busy.to_string().contains("E_SHARED_LOCK_BUSY"), "{busy}");
    drop(external);

    // Unclaimed lock path is denied.
    let denied = host
        .call(
            "locker",
            Method::Apply,
            &json!({"mode": "simple", "lock": unclaimed}),
            &ctx,
            None,
        )
        .unwrap_err();
    assert!(
        denied.to_string().contains("write outside granted claims"),
        "{denied}"
    );
    Ok(())
}
