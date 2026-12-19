use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    num::NonZeroU16,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Preferences {
    pub port: NonZeroU16,
    pub auto_start: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            port: NonZeroU16::new(8787).unwrap(),
            auto_start: true,
        }
    }
}

#[derive(Serialize)]
pub struct Status {
    #[serde(flatten)]
    preferences: Preferences,
    running: bool,
    error: Option<String>,
}

struct Worker {
    child: Child,
    responses: Receiver<Value>,
}

const STARTUP_ERROR: &str = "Service startup failed. Check your data directory and Windows login.";
const LOST: &str = "The service stopped responding. Restart it and check the last operation.";

impl Worker {
    fn launch(mut command: Command, port: NonZeroU16) -> Result<Self, String> {
        let mut child = command
            .arg(port.to_string())
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Could not launch the bundled service. Check the installation.")?;
        let stdout = child.stdout.take().unwrap();
        let (tx, responses) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let Ok(value) = serde_json::from_str(&line) else {
                    break;
                };
                if tx.send(value).is_err() {
                    break;
                }
            }
        });
        let worker = Self { child, responses };
        let hello = worker
            .responses
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| STARTUP_ERROR)?;
        if hello["ready"] != true || hello["port"] != port.get() {
            return Err(hello["error"].as_str().unwrap_or(STARTUP_ERROR).into());
        }
        Ok(worker)
    }

    fn exchange(&mut self, frame: &[u8]) -> Option<Value> {
        self.child.stdin.as_mut()?.write_all(frame).ok()?;
        self.responses.recv_timeout(Duration::from_secs(95)).ok()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // EOF tells our service to drain connections. Never signal a process by port.
        self.child.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Service {
    config: PathBuf,
    preferences: Preferences,
    command: Box<dyn Fn() -> Command + Send>,
    worker: Option<Worker>,
    error: Option<String>,
}

pub fn launcher(resources: PathBuf) -> Command {
    if tauri::is_dev() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut command = Command::new(root.join(".venv/Scripts/python.exe"));
        command
            .arg(root.join("scripts/pack_backend.py"))
            .current_dir(root);
        command
    } else {
        let dir = resources.join("lab-service");
        let mut command = Command::new(dir.join("lab-service.exe"));
        command.current_dir(dir);
        command
    }
}

impl Service {
    pub fn new(config: PathBuf, command: impl Fn() -> Command + Send + 'static) -> Self {
        let mut service = Self {
            config,
            preferences: Preferences::default(),
            command: Box::new(command),
            worker: None,
            error: None,
        };
        match fs::read(&service.config) {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(settings) => service.preferences = settings,
                Err(_) => {
                    service.error = Some("Invalid desktop settings. Save settings again.".into())
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => service.error = Some("Could not read desktop settings.".into()),
        }
        if service.error.is_none() && service.preferences.auto_start {
            service.start();
        }
        service
    }

    pub fn status(&mut self) -> Status {
        if let Some(worker) = &mut self.worker {
            if !matches!(worker.child.try_wait(), Ok(None)) {
                self.worker = None;
                self.error = Some("The service exited unexpectedly.".into());
            }
        }
        Status {
            running: self.worker.is_some(),
            preferences: self.preferences,
            error: self.error.clone(),
        }
    }

    pub fn start(&mut self) -> Status {
        if !self.status().running {
            self.error = None;
            match Worker::launch((self.command)(), self.preferences.port) {
                Ok(worker) => self.worker = Some(worker),
                Err(message) => self.error = Some(message),
            }
        }
        self.status()
    }

    pub fn stop(&mut self) -> Status {
        self.worker = None;
        self.error = None;
        self.status()
    }

    pub fn restart(&mut self) -> Status {
        self.stop();
        self.start()
    }

    pub fn configure(&mut self, settings: Preferences) -> Result<Status, String> {
        let tmp = self
            .config
            .with_extension(format!("{}.tmp", std::process::id()));
        fs::create_dir_all(self.config.parent().unwrap())
            .and_then(|_| fs::write(&tmp, serde_json::to_vec(&settings)?))
            .and_then(|_| fs::rename(&tmp, &self.config))
            .map_err(|_| "Could not save desktop settings.")?;
        let restart = self.status().running && self.preferences.port != settings.port;
        self.preferences = settings;
        self.error = None;
        Ok(if restart {
            self.restart()
        } else {
            self.status()
        })
    }

    pub fn request(&mut self, message: Value) -> Result<Value, String> {
        let mut frame = serde_json::to_vec(&message).map_err(|_| "Invalid message.")?;
        frame.push(b'\n');
        if frame.len() > 1024 * 1024 {
            return Err("Request too large.".into());
        }
        let worker = self.worker.as_mut().ok_or("Service is stopped.")?;
        // Reset the connection after a timeout so a late reply can never be
        // mistaken for the next operation's result.
        let Some(mut reply) = worker.exchange(&frame) else {
            self.worker = None;
            self.error = Some(LOST.into());
            return Err(LOST.into());
        };
        if let Some(error) = reply["error"].as_str() {
            return Err(error.into());
        }
        Ok(reply["result"].take())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::TcpListener;

    #[test]
    fn preferences_have_a_valid_port_and_match_ipc_names() {
        assert_eq!(
            serde_json::to_value(Preferences::default()).unwrap(),
            json!({"port": 8787, "autoStart": true})
        );
        for port in [0, -1, 65536] {
            let input = json!({"port": port, "autoStart": true});
            assert!(serde_json::from_value::<Preferences>(input).is_err());
        }
    }

    #[test]
    #[ignore = "requires the frozen Windows service and current-user DPAPI"]
    fn packaged_lifecycle() {
        let build = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("build");
        let data = build.join(format!("smoke-{}", std::process::id()));
        fs::create_dir(&data).unwrap();
        let config = data.join("settings.json");
        let launch = {
            let dir = data.clone();
            move || {
                let mut command = Command::new(build.join("lab-service/lab-service.exe"));
                command
                    .env_remove("LAB_MCP_TLS_CONFIG")
                    .env_remove("LAB_REQUESTS_PER_MINUTE")
                    .env("LAB_DATA_DIR", &dir);
                command
            }
        };
        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut settings = Preferences {
            port: NonZeroU16::new(busy.local_addr().unwrap().port()).unwrap(),
            auto_start: false,
        };
        fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
        let mut service = Service::new(config.clone(), launch.clone());
        assert!(!service.status().running);
        let conflict = service.start();
        assert!(!conflict.running);
        assert!(conflict.error.unwrap().contains("Port unavailable"));
        drop(busy);

        assert!(service.start().running);
        let status = json!({"method":"GET","path":"/api/v1/status"});
        assert_eq!(
            service.request(status.clone()).unwrap()["port"],
            settings.port.get()
        );

        let next = TcpListener::bind("127.0.0.1:0").unwrap();
        settings.port = NonZeroU16::new(next.local_addr().unwrap().port()).unwrap();
        drop(next);
        settings.auto_start = true;
        assert!(service.configure(settings).unwrap().running);
        assert_eq!(
            service.request(status.clone()).unwrap()["port"],
            settings.port.get()
        );
        assert!(!service.stop().running);
        assert!(service.request(status.clone()).is_err());
        let mut relaunched = Service::new(config, launch);
        assert!(relaunched.status().running);
        assert!(relaunched.restart().running);
        assert_eq!(
            relaunched.request(status).unwrap()["port"],
            settings.port.get()
        );
        assert!(!relaunched.stop().running);
        fs::remove_dir_all(data).unwrap();
    }
}
