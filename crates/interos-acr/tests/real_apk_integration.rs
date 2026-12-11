// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

use interos_acr::manager::{run_manifest_activity_lifecycle, AcrAppInstance, AcrManager};
use interos_acr::runtime::DalvikVmState;
use interos_android_format::apk::ApkPackage;
use interos_android_format::dex::DexPackage;
use interos_android_format::resources::ResourceValue;

#[test]
fn fossify_file_manager_real_apk_parse_attestation_resources_and_framework_apis() {
    let apk_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("emulator")
        .join("data")
        .join("apps")
        .join("fossify_file_manager.apk");
    if !apk_path.exists() {
        eprintln!("skipping real APK test: {:?} not present", apk_path);
        return;
    }

    let bytes = std::fs::read(&apk_path).expect("read fossify_file_manager.apk");
    let apk = ApkPackage::parse(&bytes).expect("parse fossify_file_manager.apk");
    assert_eq!(apk.manifest.package_name, "org.fossify.filemanager");
    assert!(!apk.classes_dex.is_empty(), "primary classes.dex must be non-empty");
    assert!(
        !apk.manifest.activities.is_empty(),
        "real APK must declare activities"
    );

    // 1. Fail-closed attestation: untrusted third-party APK must be refused by AcrManager.
    let mut manager = AcrManager::new();
    assert!(
        manager.install_and_launch(&bytes, 9001, 64 * 1024 * 1024).is_err(),
        "untrusted real-world APK must fail closed without owner trust"
    );

    // 2. Parse primary DEX + multidex + resources.arsc from the real APK.
    let dex = DexPackage::parse(&apk.classes_dex).expect("parse primary classes.dex");
    let table = apk
        .resource_table
        .as_ref()
        .expect("fossify_file_manager.apk must carry resources.arsc")
        .clone();

    let mut vm = DalvikVmState::new();
    vm.package_name = apk.manifest.package_name.clone();
    vm.set_resource_table(table.clone());

    // Find a real string resource ID from resources.arsc and feed it to Toast.makeText(ctx, resId, 0).
    let (sample_res_id, expected_res_str) = table
        .packages
        .iter()
        .flat_map(|(&pkg_id, pkg)| {
            pkg.entries.iter().filter_map(move |(&(type_id, entry_id), entry)| {
                if let ResourceValue::String(ref s) = entry.value {
                    if !s.is_empty() {
                        let res_id = ((pkg_id & 0xFF) << 24)
                            | (((type_id as u32) & 0xFF) << 16)
                            | ((entry_id as u32) & 0xFFFF);
                        return Some((res_id, s.clone()));
                    }
                }
                None
            })
        })
        .next()
        .expect("resources.arsc must contain non-empty string entries");

    let ctx_id = vm.allocate_object("Landroid/app/Activity;").unwrap();
    let toast_id = vm
        .dispatch_framework_method(
            &dex,
            "Landroid/widget/Toast;",
            "makeText",
            &[0, 1, 2],
            &[ctx_id, sample_res_id, 0],
        )
        .expect("Toast.makeText with real resources.arsc string ID");
    vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "show", &[0], &[toast_id])
        .unwrap();
    assert_eq!(vm.shown_toasts.len(), 1);
    assert_eq!(vm.shown_toasts[0].text, expected_res_str);
    vm.dispatch_framework_method(&dex, "Landroid/widget/Toast;", "cancel", &[0], &[toast_id])
        .unwrap();
    assert!(vm.shown_toasts.is_empty());

    // Exercise Color + Bundle/Intent typed extras on the real APK's VM/DEX context.
    let hex_s = vm.allocate_string("#FF336699").unwrap();
    let color = vm
        .dispatch_framework_method(&dex, "Landroid/graphics/Color;", "parseColor", &[0], &[hex_s])
        .unwrap();
    assert_eq!(color, 0xFF33_6699);

    let intent_id = vm.allocate_object("Landroid/content/Intent;").unwrap();
    vm.dispatch_framework_method(&dex, "Landroid/content/Intent;", "<init>", &[0], &[intent_id])
        .unwrap();
    let k_str = vm.allocate_string("path").unwrap();
    let v_str = vm.allocate_string("/sdcard/Documents").unwrap();
    vm.dispatch_framework_method(
        &dex,
        "Landroid/content/Intent;",
        "putExtra",
        &[0, 1, 2],
        &[intent_id, k_str, v_str],
    )
    .unwrap();
    let got_id = vm
        .dispatch_framework_method(
            &dex,
            "Landroid/content/Intent;",
            "getStringExtra",
            &[0, 1],
            &[intent_id, k_str],
        )
        .unwrap();
    assert_eq!(vm.get_string_payload(got_id).as_deref(), Some("/sdcard/Documents"));

    // 3. Probe real manifest launcher activity lifecycle honestly (reports exact state or gap).
    let mut all_dexes = vec![dex];
    for extra in &apk.secondary_dex {
        if let Ok(parsed) = DexPackage::parse(extra) {
            all_dexes.push(parsed);
        }
    }
    let lifecycle_res = run_manifest_activity_lifecycle(
        &mut vm,
        &all_dexes,
        &apk,
        "org.fossify.filemanager",
        None,
    );
    if let Err(err) = &lifecycle_res {
        if let Ok(act) = interos_acr::manager::resolve_manifest_activity_reporting(
            &apk,
            &all_dexes,
            "org.fossify.filemanager",
            None,
        ) {
            let act_id = vm.allocate_object(&act.class_name).unwrap_or(0);
            if let Some(init_dex) = all_dexes.iter().find(|d| d.methods.iter().any(|m| m.class_name == act.class_name && m.method_name == "<init>")) {
                let init_res = vm.invoke_method_with_args(init_dex, &act.class_name, "<init>", &[act_id]);
                let init_ex = if let Err(interos_acr::runtime::DalvikVmError::UnhandledException(ex_id)) = init_res {
                    vm.describe_exception(ex_id)
                } else {
                    None
                };
                eprintln!(
                    "fossify <init> class={} result={:?} ex={:?} trace={:?} diag={:?}",
                    act.class_name,
                    init_res,
                    init_ex,
                    vm.last_exception_trace(),
                    vm.last_unsupported_api()
                );
            }
            let mut cur = act.class_name.clone();
            for _ in 0..16 {
                if let Some(d) = all_dexes.iter().find(|d| d.methods.iter().any(|m| m.class_name == cur && m.method_name == "onCreate")) {
                    let vm_err = vm.invoke_method_with_args(d, &cur, "onCreate", &[act_id, 0]);
                    let create_ex = if let Err(interos_acr::runtime::DalvikVmError::UnhandledException(ex_id)) = vm_err {
                        vm.describe_exception(ex_id)
                    } else {
                        None
                    };
                    eprintln!(
                        "fossify onCreate class={} result={:?} ex={:?} trace={:?} diag={:?}",
                        cur,
                        vm_err,
                        create_ex,
                        vm.last_exception_trace(),
                        vm.last_unsupported_api()
                    );
                    break;
                }
                match all_dexes.iter().find_map(|d| d.superclass_of(&cur).map(String::from)) {
                    Some(sup) => cur = sup,
                    None => break,
                }
            }
        }
        eprintln!("fossify_file_manager launcher lifecycle probe result: {:?}", err);
    }

    // 4. Drive SplashActivity through a real AcrManager ComponentHost so
    //    Context.startActivity dispatches MainActivity inside the same app domain.
    if let Ok(act) = interos_acr::manager::resolve_manifest_activity_reporting(
        &apk,
        &all_dexes,
        "org.fossify.filemanager",
        None,
    ) {
        let mut host_manager = AcrManager::new();
        let probe_pid = 2001u32;
        let mut app = AcrAppInstance::new_with_uid(
            probe_pid,
            probe_pid as u64,
            10200,
            &apk.manifest.package_name,
            apk.manifest.target_sdk.max(34),
            9002,
            64 * 1024 * 1024,
            apk.classes_dex.clone(),
        );
        let primary_copy = DexPackage::parse(&apk.classes_dex).unwrap();
        let secondary_copies: Vec<DexPackage> = apk
            .secondary_dex
            .iter()
            .filter_map(|extra| DexPackage::parse(extra).ok())
            .collect();
        let vm_primary = DexPackage::parse(&apk.classes_dex).unwrap();
        let vm_secondary: Vec<DexPackage> = apk
            .secondary_dex
            .iter()
            .filter_map(|extra| DexPackage::parse(extra).ok())
            .collect();
        app.parsed_dex = Some(primary_copy);
        app.secondary_dex = secondary_copies;
        app.resource_table = Some(table.clone());
        app.vm.set_resource_table(table.clone());
        app.vm.set_layout_xmls(interos_acr::manager::extract_apk_layout_xmls(&bytes));
        app.vm.set_style_bags(interos_acr::manager::extract_apk_style_bags(&bytes));
        app.vm.set_primary_dex(vm_primary);
        app.vm.set_secondary_dexes(vm_secondary);
        app.declared_activities = apk.manifest.activities.clone();
        app.declared_components = apk.manifest.declared_components();
        app.bind_storage_context();
        host_manager.apps.insert(probe_pid, app);
        host_manager.active_pid = Some(probe_pid);

        let managed_res = host_manager.run_managed_activity_lifecycle(probe_pid, &act.class_name);
        let probe_app = host_manager.apps.get(&probe_pid).unwrap();
        let ex_desc = probe_app
            .vm
            .pending_exception
            .and_then(|id| probe_app.vm.describe_exception(id));
        eprintln!(
            "fossify managed_lifecycle class={} result={:?} ex={:?} trace={:?} diag={:?}",
            act.class_name,
            managed_res,
            ex_desc,
            probe_app.vm.last_exception_trace(),
            probe_app.vm.last_unsupported_api()
        );
    }
}
