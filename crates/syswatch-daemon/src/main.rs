use std::process::ExitCode;
use syswatch_core::MonitoringConfig;
use syswatch_core::protocol::{ErrorCode, ProtocolError, Request, RequestCommand, Response};
use syswatch_daemon::{
    DaemonError, clock::SystemClock, sampler::LiveSampler, scheduler::Scheduler, signals,
};

fn run() -> Result<(), DaemonError> {
    let config = MonitoringConfig::default();
    let sampler = LiveSampler::new().map_err(DaemonError::Collector)?;
    let (receiver, signal_handle) = signals::install().map_err(DaemonError::Signal)?;
    let mut scheduler = Scheduler::new(SystemClock::new(receiver), sampler, config);
    eprintln!(
        "wok-daemon: version {}, aggregate {:?}, processes {:?}",
        env!("CARGO_PKG_VERSION"),
        config.aggregate_interval(),
        config.process_interval()
    );
    let socket = match syswatch_core::ipc::socket_path() {
        Ok(socket) => socket,
        Err(error) => {
            signal_handle.stop();
            return Err(DaemonError::SocketPath(error));
        }
    };
    let latest = scheduler.latest_handle();
    let action_latest = std::sync::Arc::clone(&latest);
    let update_latest = std::sync::Arc::clone(&latest);
    // The per-tick dismissal refresh reads this path; the check thread requires it too.
    latest
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .set_state_path(syswatch_core::update::state_path().ok());
    // Two process intervals: the scan behind an action may be one interval old.
    let max_observation_age_ms = config.process_interval().as_millis() as u64 * 2;
    let server = match syswatch_daemon::ipc::start(
        socket.clone(),
        move || {
            latest
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cached()
        },
        move |request: &Request| match request.command {
            RequestCommand::ClosePreview | RequestCommand::CloseConfirm => {
                let finding = request
                    .finding
                    .expect("decode_request requires a finding for close commands");
                let latest = action_latest
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                syswatch_daemon::action::answer(
                    request.command,
                    finding,
                    latest.action_state().as_ref(),
                    max_observation_age_ms,
                    &mut syswatch_core::UnixSignalSender,
                )
            }
            RequestCommand::Dismiss => {
                let finding = request
                    .finding
                    .expect("decode_request requires a finding for dismiss");
                let mut latest = action_latest
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !latest.served(&finding) {
                    return Response::error(ProtocolError {
                        code: ErrorCode::NotFound,
                        message: format!(
                            "finding {} is not among the current advisory findings",
                            finding.reference()
                        ),
                    });
                }
                latest.dismiss(finding);
                Response::dismiss_result(finding)
            }
            RequestCommand::Explain => {
                let pid = request
                    .pid
                    .expect("decode_request requires a pid for explain");
                let latest = action_latest
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                latest
                    .explanation(pid, request.start_time_secs)
                    .map_or_else(
                        || {
                            Response::error(ProtocolError {
                                code: ErrorCode::Unavailable,
                                message:
                                    "explain is not available until the observation window is ready"
                                        .into(),
                            })
                        },
                        Response::explain,
                    )
            }
            RequestCommand::Status | RequestCommand::Processes | RequestCommand::Suggestions => {
                Response::error(ProtocolError {
                    code: ErrorCode::UnsupportedCommand,
                    message: "not an action command".into(),
                })
            }
        },
    ) {
        Ok(server) => server,
        Err(error) => {
            signal_handle.stop();
            return Err(DaemonError::Socket(error));
        }
    };
    eprintln!("wok-daemon: serving at {}", socket.display());
    syswatch_daemon::update_check::start(update_latest);
    let result = scheduler.run().map_err(DaemonError::Scheduler);
    if let Err(error) = server.shutdown() {
        eprintln!("wok-daemon: socket cleanup: {error}");
    }
    signal_handle.stop();
    result?;
    eprintln!("wok-daemon: stopped");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("wok-daemon: {error}");
            ExitCode::FAILURE
        }
    }
}
