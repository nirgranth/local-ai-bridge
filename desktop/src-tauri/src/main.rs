#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod service;
use serde_json::{json, Value};
use service::{launcher, Preferences, Service, Status};
use std::{
    num::NonZeroU16,
    sync::{Arc, Mutex},
};
use tauri::{Manager, State};

type Shared = Arc<Mutex<Service>>;

async fn access<T: Send + 'static>(
    state: State<'_, Shared>,
    operation: impl FnOnce(&mut Service) -> T + Send + 'static,
) -> Result<T, String> {
    let service = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let mut service = service.lock().map_err(|_| "Service state unavailable.")?;
        Ok(operation(&mut service))
    })
    .await
    .map_err(|_| "Unable to complete service operation.")?
}

#[tauri::command]
async fn service_status(state: State<'_, Shared>) -> Result<Status, String> {
    access(state, Service::status).await
}

#[tauri::command]
async fn start_service(state: State<'_, Shared>) -> Result<Status, String> {
    access(state, Service::start).await
}

#[tauri::command]
async fn stop_service(state: State<'_, Shared>) -> Result<Status, String> {
    access(state, Service::stop).await
}

#[tauri::command]
async fn restart_service(state: State<'_, Shared>) -> Result<Status, String> {
    access(state, Service::restart).await
}

#[tauri::command]
async fn configure_service(
    state: State<'_, Shared>,
    port: NonZeroU16,
    auto_start: bool,
) -> Result<Status, String> {
    access(state, move |service| {
        service.configure(Preferences { port, auto_start })
    })
    .await?
}

#[tauri::command]
async fn request(
    state: State<'_, Shared>,
    method: String,
    path: String,
    body: Option<Value>,
) -> Result<Value, String> {
    access(state, move |service| {
        service.request(json!({
            "method": method, "path": path, "body": body
        }))
    })
    .await?
}

// Runs on the STA window thread initialized by WebView2.
#[tauri::command]
fn pick_folder(window: tauri::Window) -> Result<Option<String>, String> {
    use windows::Win32::{
        System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER},
        UI::Shell::{
            FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS,
            SIGDN_FILESYSPATH,
        },
    };
    let owner = window.hwnd().map_err(|_| "Window unavailable.")?;
    let pick = || -> windows::core::Result<Option<String>> {
        // SAFETY: This command runs synchronously on the owning window's thread.
        // The shell allocates the path using CoTaskMemAlloc. Copy it before freeing.
        unsafe {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetOptions(dialog.GetOptions()? | FOS_FORCEFILESYSTEM | FOS_PICKFOLDERS)?;
            if let Err(error) = dialog.Show(Some(owner)) {
                if error.code() == windows::core::HRESULT::from_win32(1223) {
                    return Ok(None);
                }
                return Err(error);
            }
            let path = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
            let result = path.to_string();
            CoTaskMemFree(Some(path.as_ptr().cast()));
            Ok(Some(result?))
        }
    };
    pick().map_err(|_| "Could not open folder picker.".into())
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let config = app.path().app_config_dir()?.join("settings.json");
            let resources = app.path().resource_dir()?;
            let service = Service::new(config, move || launcher(resources.clone()));
            app.manage(Arc::new(Mutex::new(service)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            service_status,
            start_service,
            stop_service,
            restart_service,
            configure_service,
            request,
            pick_folder
        ])
        .build(tauri::generate_context!())
        .expect("Unable to open Local AI Bridge")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                // If a request is still in flight, process exit closes stdin as well.
                if let Ok(mut service) = app.state::<Shared>().try_lock() {
                    service.stop();
                }
            }
        });
}
