//! Плагин YaJarvis «Tailscale».
//!
//! Поднимает узел Tailscale в userspace (netstack, без TUN/root/маршрутов/DNS) и публикует
//! TCP-порт в tailnet, проксируя его на локальную панель Jarvis.
//!
//! stdout занят бинарным JSON-RPC, поэтому все сообщения идут только в stderr.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use jarvis_plugin_sdk::{Map, Plugin, Response, Value, json, process};
use tailscale::tsnet::Server;
use tailscale::{Device, DeviceState, RegistrationError, netstack};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};

const DEFAULT_HOSTNAME_PREFIX: &str = "yajarvis";
const DEFAULT_TARGET: &str = "127.0.0.1:8080";
const DEFAULT_LISTEN_PORT: u16 = 8080;
const DEFAULT_SSH_PORT: u16 = 2222;
/// Локальный Dropbear, который YaJarvis держит на колонке (порт 2222).
const SSH_TARGET: &str = "127.0.0.1:2222";
const DEFAULT_BUFFER_KIB: usize = 32;
const MIN_BUFFER_KIB: usize = 8;
const MAX_BUFFER_KIB: usize = 512;
const DEFAULT_MAX_CONNS: usize = 16;
const MAX_CONNS_LIMIT: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const ACTION_MESSAGE_LIMIT: usize = 500;

/// Настройки плагина, разобранные из `settings` ядра.
#[derive(Clone, PartialEq, Eq)]
struct Settings {
    enabled: bool,
    /// Секрет. Никогда не пишется в лог и не возвращается в ответах.
    auth_key: String,
    /// Пусто — автоимя `yajarvis-<ID>`.
    hostname: String,
    listen_port: u16,
    target: String,
    /// Открывать ли второй порт в tailnet для локального Dropbear. По умолчанию выключено.
    ssh_enabled: bool,
    /// Порт на tailnet-адресе узла, который проксируется на [`SSH_TARGET`].
    ssh_port: u16,
    buffer_kib: usize,
    max_conns: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            auth_key: String::new(),
            hostname: String::new(),
            listen_port: DEFAULT_LISTEN_PORT,
            target: DEFAULT_TARGET.to_owned(),
            ssh_enabled: false,
            ssh_port: DEFAULT_SSH_PORT,
            buffer_kib: DEFAULT_BUFFER_KIB,
            max_conns: DEFAULT_MAX_CONNS,
        }
    }
}

impl std::fmt::Debug for Settings {
    /// Ключ авторизации не печатается никогда, даже в отладочном выводе и тестах.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let auth_key = if self.auth_key.is_empty() { "<пусто>" } else { "<скрыт>" };
        f.debug_struct("Settings")
            .field("enabled", &self.enabled)
            .field("auth_key", &auth_key)
            .field("hostname", &self.hostname)
            .field("listen_port", &self.listen_port)
            .field("target", &self.target)
            .field("ssh_enabled", &self.ssh_enabled)
            .field("ssh_port", &self.ssh_port)
            .field("buffer_kib", &self.buffer_kib)
            .field("max_conns", &self.max_conns)
            .finish()
    }
}

fn number_setting(map: &Map<String, Value>, key: &str) -> Option<u64> {
    match map.get(key)? {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_f64().filter(|v| v.is_finite() && *v >= 0.0).map(|v| v as u64)),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Разбирает `settings` ядра. Для пароля `auth_key`: пустая строка сохраняет прежний секрет
/// (так панель поступает, когда поле не меняли), `null` удаляет секрет.
fn parse_settings(map: &Map<String, Value>, previous: &Settings) -> Settings {
    let enabled = map.get("enabled").and_then(Value::as_bool).unwrap_or(previous.enabled);
    let auth_key = match map.get("auth_key") {
        Some(Value::String(value)) => {
            let value = value.trim();
            if value.is_empty() {
                previous.auth_key.clone()
            } else {
                value.to_owned()
            }
        }
        Some(Value::Null) => String::new(),
        _ => previous.auth_key.clone(),
    };
    let hostname = match map.get("hostname").and_then(Value::as_str) {
        Some(raw) => sanitize_hostname(raw),
        None => previous.hostname.clone(),
    };
    let listen_port = match number_setting(map, "listen_port") {
        Some(port) if (1..=65535).contains(&port) => port as u16,
        Some(_) => DEFAULT_LISTEN_PORT,
        None => previous.listen_port,
    };
    let target = match map.get("target").and_then(Value::as_str) {
        Some(raw) => {
            let raw = raw.trim();
            if raw.is_empty() {
                DEFAULT_TARGET.to_owned()
            } else {
                raw.to_owned()
            }
        }
        None => previous.target.clone(),
    };
    let ssh_enabled = map
        .get("ssh_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(previous.ssh_enabled);
    let ssh_port = match number_setting(map, "ssh_port") {
        Some(port) if (1..=65535).contains(&port) => port as u16,
        Some(_) => DEFAULT_SSH_PORT,
        None => previous.ssh_port,
    };
    let buffer_kib = match number_setting(map, "buffer_kib") {
        Some(value) => value.clamp(MIN_BUFFER_KIB as u64, MAX_BUFFER_KIB as u64) as usize,
        None => previous.buffer_kib,
    };
    let max_conns = match number_setting(map, "max_conns") {
        Some(value) => value.clamp(1, MAX_CONNS_LIMIT as u64) as usize,
        None => previous.max_conns,
    };
    Settings {
        enabled,
        auth_key,
        hostname,
        listen_port,
        target,
        ssh_enabled,
        ssh_port,
        buffer_kib,
        max_conns,
    }
}

/// Приводит имя узла к виду, который принимает Tailscale: строчная латиница, цифры, дефис.
fn sanitize_hostname(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        let ch = ch.to_ascii_lowercase();
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if matches!(ch, '-' | '_' | '.' | ' ') && !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 63 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Имя по умолчанию: `yajarvis-<6 hex из /etc/machine-id>`, иначе из hostname системы.
fn default_hostname() -> String {
    if let Ok(machine_id) = std::fs::read_to_string("/etc/machine-id") {
        let suffix: String = machine_id
            .trim()
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric())
            .take(6)
            .collect::<String>()
            .to_ascii_lowercase();
        if !suffix.is_empty() {
            return format!("{DEFAULT_HOSTNAME_PREFIX}-{suffix}");
        }
    }
    if let Ok(host) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let suffix: String = sanitize_hostname(&host).chars().take(24).collect();
        let suffix = suffix.trim_matches('-');
        if !suffix.is_empty() {
            return format!("{DEFAULT_HOSTNAME_PREFIX}-{suffix}");
        }
    }
    DEFAULT_HOSTNAME_PREFIX.to_owned()
}

fn validate_target(target: &str) -> Result<(), String> {
    if target.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("адрес панели не должен содержать пробелы".into());
    }
    let Some((host, port)) = target.rsplit_once(':') else {
        return Err("адрес панели должен быть вида 127.0.0.1:8080".into());
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err("в адресе панели не указан хост".into());
    }
    match port.parse::<u16>() {
        Ok(port) if port > 0 => Ok(()),
        _ => Err("некорректный порт в адресе панели".into()),
    }
}

fn validate_ports(settings: &Settings) -> Result<(), String> {
    if settings.ssh_enabled && settings.ssh_port == settings.listen_port {
        return Err(format!(
            "SSH-порт {} совпадает с портом панели {}: укажите разные порты в настройках плагина.",
            settings.ssh_port, settings.listen_port
        ));
    }
    Ok(())
}

#[derive(Clone)]
enum Phase {
    Disabled,
    Starting,
    Running { ip: Ipv4Addr, port: u16, ssh_port: Option<u16> },
    NeedsLogin,
    NeedsApproval,
    Expired,
    Error(String),
}

/// Команда подключения к Dropbear через tailnet.
fn ssh_command(ip: Ipv4Addr, port: u16) -> String {
    if port == 22 {
        format!("ssh root@{ip}")
    } else {
        format!("ssh -p {port} root@{ip}")
    }
}

fn render(phase: &Phase, settings: &Settings) -> String {
    match phase {
        Phase::Disabled => "Tailscale выключен в настройках плагина.".to_owned(),
        Phase::Starting => "Tailscale подключается к tailnet…".to_owned(),
        Phase::NeedsLogin => {
            "Tailscale требует входа в аккаунт: укажите действующий ключ авторизации (auth_key) в настройках плагина и сохраните настройки.".to_owned()
        }
        Phase::NeedsApproval => {
            "Узел Tailscale ожидает одобрения администратора в консоли Tailscale.".to_owned()
        }
        Phase::Expired => {
            "Ключ узла Tailscale истёк: укажите новый ключ авторизации (auth_key) в настройках плагина.".to_owned()
        }
        Phase::Error(message) => format!("Tailscale не работает: {message}"),
        Phase::Running { ip, port, ssh_port } => {
            let mut text = format!(
                "Tailscale работает. Адрес в tailnet: {ip}, порт {port}. Панель Jarvis: http://{ip}:{port}/ → {}.",
                settings.target
            );
            if let Some(ssh_port) = ssh_port {
                text.push_str(&format!(" SSH (Dropbear): {}.", ssh_command(*ip, *ssh_port)));
            }
            text
        }
    }
}

fn truncate_chars(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(limit.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn clean_detail(raw: &str) -> String {
    let text: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    truncate_chars(text.trim(), 160)
}

fn describe_registration_error(reason: &RegistrationError) -> String {
    match reason {
        RegistrationError::AuthRejected(detail) => {
            format!("Tailscale отклонил ключ авторизации: {}", clean_detail(detail))
        }
        RegistrationError::KeyExpired => "ключ узла истёк, нужен новый ключ авторизации".to_owned(),
        RegistrationError::LoggedOut => "узел разлогинен, нужен новый ключ авторизации".to_owned(),
        RegistrationError::NetworkUnreachable => "нет связи с серверами Tailscale".to_owned(),
        RegistrationError::NeedsLogin(_) => "требуется вход в аккаунт Tailscale".to_owned(),
        RegistrationError::NodeRemoved => {
            "узел удалён из tailnet, ожидаю повторной регистрации".to_owned()
        }
        RegistrationError::Timeout => "истекло время ожидания регистрации в Tailscale".to_owned(),
        RegistrationError::Control(detail) => {
            format!("сервер Tailscale вернул ошибку: {}", clean_detail(detail))
        }
        other => clean_detail(&other.to_string()),
    }
}

fn phase_from_state(state: &DeviceState) -> Phase {
    match state {
        DeviceState::Running | DeviceState::Connecting | DeviceState::Reauthenticating => {
            Phase::Starting
        }
        DeviceState::NeedsLogin(_) => Phase::NeedsLogin,
        DeviceState::NeedsMachineAuth => Phase::NeedsApproval,
        DeviceState::Expired => Phase::Expired,
        DeviceState::NodeRemoved => {
            Phase::Error("узел удалён из tailnet, ожидаю повторной регистрации".to_owned())
        }
        DeviceState::Failed(reason) => Phase::Error(describe_registration_error(reason)),
        _ => Phase::Starting,
    }
}

struct Inner {
    settings: RwLock<Settings>,
    phase: Mutex<Phase>,
    /// Поколение настроек: любой `send_modify` будит супервизор и перезапускает сессию.
    wake: watch::Sender<u64>,
    supervisor: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Inner {
    fn settings(&self) -> Settings {
        self.settings.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_phase(&self, phase: Phase) {
        *self.phase.lock().unwrap_or_else(|e| e.into_inner()) = phase;
    }

    fn phase(&self) -> Phase {
        self.phase.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn status_text(&self) -> String {
        render(&self.phase(), &self.settings())
    }

    fn address_text(&self) -> String {
        match self.phase() {
            Phase::Running { ip, port, ssh_port } => {
                let mut text = format!(
                    "Адрес этого устройства в Tailscale: {ip}, порт {port}. Панель: http://{ip}:{port}/."
                );
                if let Some(ssh_port) = ssh_port {
                    text.push_str(&format!(" SSH (Dropbear): {}.", ssh_command(ip, ssh_port)));
                }
                text
            }
            _ => self.status_text(),
        }
    }

    fn trigger_restart(&self) {
        self.wake
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }
}

enum Outcome {
    /// Настройки изменились или запрошен перезапуск — новая сессия без задержки.
    Restart,
    /// Ошибка: показать в статусе и повторить с экспоненциальной паузой.
    Failed(String),
}

/// Временный сбой регистрации/связи: сессию нужно пересоздать, супервизор повторит
/// с экспоненциальной паузой. Постоянные ошибки (отклонённый ключ и т.п.) ждут смены
/// настроек и сюда не попадают.
fn transient_failure(state: &DeviceState) -> Option<Outcome> {
    match state {
        DeviceState::Failed(reason) if !reason.is_permanent() => {
            Some(Outcome::Failed(describe_registration_error(reason)))
        }
        _ => None,
    }
}

async fn supervisor(inner: Arc<Inner>, mut wake: watch::Receiver<u64>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        wake.borrow_and_update();
        let settings = inner.settings();
        if !settings.enabled {
            inner.set_phase(Phase::Disabled);
            if wake.changed().await.is_err() {
                return;
            }
            backoff = Duration::from_secs(1);
            continue;
        }
        if let Err(message) =
            validate_target(&settings.target).and_then(|()| validate_ports(&settings))
        {
            inner.set_phase(Phase::Error(message));
            if wake.changed().await.is_err() {
                return;
            }
            backoff = Duration::from_secs(1);
            continue;
        }
        match run_session(&inner, &settings, &mut wake).await {
            Outcome::Restart => {
                backoff = Duration::from_secs(1);
            }
            Outcome::Failed(message) => {
                eprintln!("tailscale: сессия завершилась с ошибкой: {message}");
                inner.set_phase(Phase::Error(message));
                tokio::select! {
                    changed = wake.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        backoff = Duration::from_secs(1);
                    }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                }
            }
        }
    }
}

async fn close_server(server: Server) -> bool {
    match tokio::time::timeout(CLOSE_TIMEOUT, server.close(Some(CLOSE_TIMEOUT))).await {
        Ok(stopped) => stopped,
        Err(_) => false,
    }
}

async fn run_session(
    inner: &Arc<Inner>,
    settings: &Settings,
    wake: &mut watch::Receiver<u64>,
) -> Outcome {
    inner.set_phase(Phase::Starting);
    let state_dir = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(error) => {
            return Outcome::Failed(format!("нет доступа к каталогу данных плагина: {error}"));
        }
    };
    let hostname = if settings.hostname.is_empty() {
        default_hostname()
    } else {
        settings.hostname.clone()
    };
    let buffer_bytes = settings.buffer_kib.saturating_mul(1024);

    let mut server = Server::new();
    server.hostname = Some(hostname.clone());
    server.auth_key = (!settings.auth_key.is_empty()).then(|| settings.auth_key.clone());
    server.dir = Some(state_dir);
    server.ephemeral = false;
    server.configure(move |config| {
        // Узел живёт в netstack: только исходящие соединения самого движка, никаких изменений хоста.
        config.ephemeral = false;
        config.reauth_on_expiry = true;
        config.accept_routes = false;
        config.accept_dns = false;
        config.exit_node = None;
        config.advertise_routes.clear();
        config.advertise_exit_node = false;
        config.forward_all_ports = false;
        config.block_incoming = false;
        config.network_monitor = false;
        config.disable_port_mapper = true;
        config.auto_update_check = false;
        config.remote_config = false;
        config.tcp_buffer_size = Some(buffer_bytes);
        config.tcp_receive_buffer_size = Some(buffer_bytes);
    });

    if let Err(error) = server.start().await {
        let _ = close_server(server).await;
        return Outcome::Failed(format!("не удалось запустить узел Tailscale: {error}"));
    }

    let outcome = {
        match server.device().await {
            Ok(device) => serve_device(inner, settings, device, wake).await,
            Err(error) => {
                Outcome::Failed(format!("не удалось получить узел Tailscale: {error}"))
            }
        }
    };
    let _ = close_server(server).await;
    outcome
}

/// Ждёт, пока узел выйдет в tailnet, открывает слушатель и обслуживает соединения.
/// Возвращается при смене настроек (`Restart`) или ошибке (`Failed`); устройство закрывает вызывающий.
async fn serve_device(
    inner: &Arc<Inner>,
    settings: &Settings,
    device: &Device,
    wake: &mut watch::Receiver<u64>,
) -> Outcome {
    let mut states = device.watch_state();
    let mut announced_url: Option<String> = None;

    let ip = loop {
        let state = states.borrow_and_update().clone();
        if let Some(outcome) = transient_failure(&state) {
            return outcome;
        }
        if matches!(state, DeviceState::Running) {
            tokio::select! {
                biased;
                _ = wake.changed() => return Outcome::Restart,
                result = device.tailscale_ips() => match result {
                    Ok((ip, _)) => break ip,
                    Err(error) => {
                        return Outcome::Failed(format!(
                            "не удалось получить адрес узла в tailnet: {error}"
                        ));
                    }
                },
            }
        }
        if let Some(url) = state.auth_url() {
            let url = url.to_string();
            if announced_url.as_deref() != Some(url.as_str()) {
                // Ссылку на вход показываем только в stderr (журнал плагина), не в озвучке.
                eprintln!("tailscale: требуется вход в аккаунт: {url}");
                announced_url = Some(url);
            }
        }
        inner.set_phase(phase_from_state(&state));
        tokio::select! {
            biased;
            _ = wake.changed() => return Outcome::Restart,
            changed = states.changed() => {
                if changed.is_err() {
                    return Outcome::Failed("узел Tailscale остановился".to_owned());
                }
            }
        }
    };

    let listen_addr = SocketAddr::from((ip, settings.listen_port));
    let listener = tokio::select! {
        biased;
        _ = wake.changed() => return Outcome::Restart,
        result = device.tcp_listen(listen_addr) => match result {
            Ok(listener) => listener,
            Err(error) => {
                return Outcome::Failed(format!(
                    "не удалось открыть порт {} в tailnet: {error}",
                    settings.listen_port
                ));
            }
        },
    };
    let ssh_listener = if settings.ssh_enabled {
        let ssh_addr = SocketAddr::from((ip, settings.ssh_port));
        let result = tokio::select! {
            biased;
            _ = wake.changed() => return Outcome::Restart,
            result = device.tcp_listen(ssh_addr) => result,
        };
        match result {
            Ok(listener) => {
                eprintln!("tailscale: слушаю {ssh_addr} -> {SSH_TARGET} (Dropbear)");
                Some(listener)
            }
            Err(error) => {
                eprintln!(
                    "tailscale: не удалось открыть SSH-порт {} в tailnet: {error}",
                    settings.ssh_port
                );
                None
            }
        }
    } else {
        None
    };
    let ssh_port = ssh_listener.as_ref().map(|_| settings.ssh_port);
    inner.set_phase(Phase::Running {
        ip,
        port: settings.listen_port,
        ssh_port,
    });
    eprintln!("tailscale: слушаю {listen_addr} -> {}", settings.target);

    let permits = Arc::new(Semaphore::new(settings.max_conns));
    loop {
        tokio::select! {
            biased;
            _ = wake.changed() => return Outcome::Restart,
            changed = states.changed() => {
                if changed.is_err() {
                    return Outcome::Failed("узел Tailscale остановился".to_owned());
                }
                let state = states.borrow_and_update().clone();
                if let Some(outcome) = transient_failure(&state) {
                    return outcome;
                }
                if !matches!(state, DeviceState::Running) {
                    inner.set_phase(phase_from_state(&state));
                    // Узел на время вышел из Running (переавторизация, обрыв связи). Слушатель
                    // и сокет остаются на месте; ждём возврата в Running без пересоздания узла.
                    loop {
                        tokio::select! {
                            biased;
                            _ = wake.changed() => return Outcome::Restart,
                            changed = states.changed() => {
                                if changed.is_err() {
                                    return Outcome::Failed("узел Tailscale остановился".to_owned());
                                }
                                let state = states.borrow_and_update().clone();
                                if let Some(outcome) = transient_failure(&state) {
                                    return outcome;
                                }
                                if !matches!(state, DeviceState::Running) {
                                    inner.set_phase(phase_from_state(&state));
                                    continue;
                                }
                                // Если после переавторизации узел получил другой адрес,
                                // пересоздаём слушатель на новом адресе.
                                let current = tokio::select! {
                                    biased;
                                    _ = wake.changed() => return Outcome::Restart,
                                    result = device.tailscale_ips() => match result {
                                        Ok((current, _)) => current,
                                        Err(error) => {
                                            return Outcome::Failed(format!(
                                                "не удалось получить адрес узла в tailnet: {error}"
                                            ));
                                        }
                                    },
                                };
                                if current != ip {
                                    return Outcome::Restart;
                                }
                                inner.set_phase(Phase::Running {
                                    ip,
                                    port: settings.listen_port,
                                    ssh_port,
                                });
                                break;
                            }
                        }
                    }
                }
            }
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        reject(stream);
                        continue;
                    };
                    // target читаем на каждое соединение: смена только адреса панели
                    // не перезапускает узел Tailscale.
                    let target = inner.settings().target;
                    tokio::spawn(async move {
                        let _permit = permit;
                        proxy(stream, &target, Some(CONNECTION_IDLE_TIMEOUT), "панели").await;
                    });
                }
                Err(error) => {
                    return Outcome::Failed(format!(
                        "ошибка приёма соединения в tailnet: {error}"
                    ));
                }
            },
            accepted = accept_ssh(ssh_listener.as_ref()) => match accepted {
                Some(Ok(stream)) => {
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        reject(stream);
                        continue;
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        // У SSH нет http-таймаута простоя: сессия может молчать сколько угодно.
                        proxy(stream, SSH_TARGET, None, "Dropbear").await;
                    });
                }
                Some(Err(message)) => return Outcome::Failed(message),
                None => {}
            },
        }
    }
}

/// Ждёт SSH-соединение в tailnet; если SSH выключен или порт не открылся — ветка select
/// никогда не срабатывает.
async fn accept_ssh(
    listener: Option<&netstack::TcpListener>,
) -> Option<Result<netstack::TcpStream, String>> {
    match listener {
        Some(listener) => Some(listener.accept().await.map_err(|error| {
            format!("ошибка приёма SSH-соединения в tailnet: {error}")
        })),
        None => std::future::pending().await,
    }
}

/// Отклоняет соединение сверх лимита коротким HTTP 503 (панель Jarvis — HTTP-сервер;
/// SSH-клиент в этом случае просто видит неверный баннер).
fn reject(mut stream: netstack::TcpStream) {
    eprintln!(
        "tailscale: лимит соединений исчерпан, отклоняю {}",
        stream.remote_addr()
    );
    tokio::spawn(async move {
        const RESPONSE: &[u8] =
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let _ = tokio::time::timeout(Duration::from_millis(300), stream.write_all(RESPONSE)).await;
    });
}

/// Проксирует одно соединение из tailnet на локальный адрес (`target`: панель или Dropbear).
/// `idle` — таймаут простоя; `None` для SSH, чтобы молчащая сессия не обрывалась.
async fn proxy(conn: netstack::TcpStream, target: &str, idle: Option<Duration>, label: &str) {
    let remote = conn.remote_addr();
    let upstream =
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(target)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                eprintln!(
                    "tailscale: не удалось подключиться к {label} {target} для {remote}: {error}"
                );
                return;
            }
            Err(_) => {
                eprintln!("tailscale: таймаут подключения к {label} {target} для {remote}");
                return;
            }
        };
    let _ = upstream.set_nodelay(true);

    let (client_read, client_write) = tokio::io::split(conn);
    let (target_read, target_write) = upstream.into_split();
    let (stop_tx, stop_rx) = watch::channel(false);
    let to_target = pump(
        client_read,
        target_write,
        stop_rx.clone(),
        stop_tx.clone(),
        idle,
    );
    let to_client = pump(target_read, client_write, stop_rx, stop_tx, idle);
    let (up, down) = tokio::join!(to_target, to_client);
    if let Err(error) = up.and(down) {
        eprintln!("tailscale: соединение {remote} прервано: {error}");
    }
}

/// Читает один кусок; `Ok(None)` — сработал таймаут простоя. При `idle = None` ждёт без таймаута.
async fn read_chunk<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle: Option<Duration>,
) -> std::io::Result<Option<usize>> {
    match idle {
        Some(idle) => match tokio::time::timeout(idle, reader.read(buf)).await {
            Ok(result) => result.map(Some),
            Err(_) => Ok(None),
        },
        None => reader.read(buf).await.map(Some),
    }
}

/// Копирует один поток в одном направлении. При простое дольше `idle` или ошибке будит парный
/// поток через `stop`, чтобы idle-соединения браузера не держали слот навсегда.
/// При `idle = None` (SSH) простоя не бывает — ждём данных, пока соединение живо.
async fn pump<R, W>(
    mut reader: R,
    mut writer: W,
    mut stop: watch::Receiver<bool>,
    stop_tx: watch::Sender<bool>,
    idle: Option<Duration>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 4096];
    loop {
        let stopped = *stop.borrow();
        if stopped {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = stop.changed() => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            result = read_chunk(&mut reader, &mut buf, idle) => match result {
                Ok(Some(0)) => {
                    // Полузакрытие: отправляем FIN другой стороне, чтение ответа продолжит парный поток.
                    let _ = writer.shutdown().await;
                    return Ok(());
                }
                Ok(Some(n)) => {
                    writer.write_all(&buf[..n]).await?;
                }
                Ok(None) => {
                    let _ = stop_tx.send(true);
                    let _ = writer.shutdown().await;
                    return Ok(());
                }
                Err(error) => {
                    let _ = stop_tx.send(true);
                    return Err(error);
                }
            }
        }
    }
}

struct TailscalePlugin {
    inner: Arc<Inner>,
}

impl TailscalePlugin {
    fn start(settings_map: &Map<String, Value>) -> Self {
        let settings = parse_settings(settings_map, &Settings::default());
        let (wake, wake_rx) = watch::channel(0u64);
        let inner = Arc::new(Inner {
            phase: Mutex::new(Phase::Starting),
            settings: RwLock::new(settings),
            wake,
            supervisor: Mutex::new(None),
        });
        let task = tokio::spawn(supervisor(inner.clone(), wake_rx));
        *inner.supervisor.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
        Self { inner }
    }
}

/// Поля, изменение которых требует пересоздания узла/слушателя. `target` сюда не входит.
fn same_session_fields(a: &Settings, b: &Settings) -> bool {
    a.enabled == b.enabled
        && a.auth_key == b.auth_key
        && a.hostname == b.hostname
        && a.listen_port == b.listen_port
        && a.ssh_enabled == b.ssh_enabled
        && a.ssh_port == b.ssh_port
        && a.buffer_kib == b.buffer_kib
        && a.max_conns == b.max_conns
}

impl Plugin for TailscalePlugin {
    fn tools(&self) -> Vec<Value> {
        // Плоский формат: без вложенного ключа "function".
        vec![
            json!({
                "type": "function",
                "name": "tailscale_status",
                "description": "Показывает состояние плагина Tailscale: подключён ли узел, его адрес в tailnet, порт панели Jarvis и SSH-порт Dropbear, если он включён.",
                "parameters": {
                    "type": "object",
                    "properties": {}
                }
            }),
            json!({
                "type": "function",
                "name": "tailscale_reconnect",
                "description": "Перезапускает подключение узла Tailscale к tailnet, например если узел завис или сменился ключ авторизации.",
                "parameters": {
                    "type": "object",
                    "properties": {}
                }
            }),
        ]
    }

    fn configure(&self, settings: Map<String, Value>) {
        let previous = self.inner.settings();
        let next = parse_settings(&settings, &previous);
        if next == previous {
            return;
        }
        let restart = !same_session_fields(&previous, &next);
        *self.inner.settings.write().unwrap_or_else(|e| e.into_inner()) = next;
        if restart {
            self.inner.trigger_restart();
        }
    }

    fn request(&self, method: &str, params: Value) -> Response<'_> {
        let method = method.to_owned();
        let inner = self.inner.clone();
        Box::pin(async move {
            match method.as_str() {
                "command" => Ok(command(&inner, params.as_str().unwrap_or_default())),
                "tool" => tool(&inner, &params),
                "panel.action" => panel_action(&inner, &params),
                _ => Ok(Value::Null),
            }
        })
    }

    fn stop(&self) {
        if let Some(task) = self.inner.supervisor.lock().unwrap_or_else(|e| e.into_inner()).take() {
            task.abort();
        }
    }
}

/// Голосовые команды. Ядро присылает уже нормализованную фразу (нижний регистр, без пунктуации);
/// на чужие фразы отвечаем `null`.
fn command(inner: &Inner, text: &str) -> Value {
    match text.trim() {
        "статус tailscale"
        | "tailscale статус"
        | "статус тейлскейл"
        | "статус тэйлскейл"
        | "статус подключения tailscale" => Value::String(inner.status_text()),
        "ip tailscale"
        | "адрес tailscale"
        | "ip адрес tailscale"
        | "адрес тейлскейл"
        | "адрес тэйлскейл"
        | "какой ip в tailscale"
        | "какой адрес в tailscale"
        | "какой ip у tailscale" => Value::String(inner.address_text()),
        "перезапусти tailscale"
        | "перезапусти тейлскейл"
        | "перезапусти тэйлскейл"
        | "переподключи tailscale"
        | "подключи tailscale"
        | "включи tailscale"
        | "включи тейлскейл" => Value::String(restart_text(inner)),
        _ => Value::Null,
    }
}

fn restart_text(inner: &Inner) -> String {
    if !inner.settings().enabled {
        return "Tailscale выключен в настройках плагина.".to_owned();
    }
    inner.trigger_restart();
    "Перезапускаю подключение Tailscale.".to_owned()
}

fn tool(inner: &Inner, params: &Value) -> Result<Value, String> {
    let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
    match name {
        "tailscale_status" => Ok(Value::String(inner.status_text())),
        "tailscale_reconnect" => Ok(Value::String(restart_text(inner))),
        _ => Err(format!("Неизвестный инструмент: {name}")),
    }
}

fn panel_action(inner: &Inner, params: &Value) -> Result<Value, String> {
    let action = params.get("action").and_then(Value::as_str).unwrap_or_default();
    match action {
        "status" => Ok(json!({
            "message": truncate_chars(&inner.status_text(), ACTION_MESSAGE_LIMIT)
        })),
        "restart" => {
            let message = restart_text(inner);
            let message = if message.starts_with("Перезапускаю") {
                format!("{message} Статус обновится через несколько секунд.")
            } else {
                message
            };
            Ok(json!({
                "message": truncate_chars(&message, ACTION_MESSAGE_LIMIT)
            }))
        }
        _ => Err(format!("Неизвестное действие: {action}")),
    }
}

fn main() -> std::io::Result<()> {
    // tailscale-rs требует явного подтверждения экспериментального статуса. Ядро запускает
    // плагин с пустым окружением, поэтому выставляем переменную сами до создания узла.
    unsafe {
        std::env::set_var("TS_RS_EXPERIMENT", "this_is_unstable_software");
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        process::serve(|init| {
            let plugin: Box<dyn Plugin> = Box::new(TailscalePlugin::start(&init.settings));
            Ok(plugin)
        })
        .await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn defaults_when_settings_are_empty() {
        let settings = parse_settings(&map(json!({})), &Settings::default());
        assert!(settings.enabled);
        assert!(settings.auth_key.is_empty());
        assert_eq!(settings.listen_port, 8080);
        assert_eq!(settings.target, "127.0.0.1:8080");
        assert!(!settings.ssh_enabled, "SSH по умолчанию выключен");
        assert_eq!(settings.ssh_port, 2222);
        assert_eq!(settings.buffer_kib, 32);
        assert_eq!(settings.max_conns, 16);
    }

    #[test]
    fn ssh_settings_are_parsed_and_trigger_restart() {
        let previous = Settings::default();
        let enabled = parse_settings(&map(json!({"ssh_enabled": true})), &previous);
        assert!(enabled.ssh_enabled);
        assert_eq!(enabled.ssh_port, 2222);
        assert!(!same_session_fields(&previous, &enabled));
        let custom = parse_settings(&map(json!({"ssh_enabled": true, "ssh_port": 2200})), &previous);
        assert_eq!(custom.ssh_port, 2200);
        assert!(!same_session_fields(&enabled, &custom));
        let bad = parse_settings(&map(json!({"ssh_port": 70000})), &custom);
        assert_eq!(bad.ssh_port, DEFAULT_SSH_PORT);
        let missing = parse_settings(&map(json!({})), &custom);
        assert!(missing.ssh_enabled);
        assert_eq!(missing.ssh_port, 2200);
    }

    #[test]
    fn ssh_port_must_differ_from_panel_port_only_when_enabled() {
        let disabled = parse_settings(&map(json!({"listen_port": 22})), &Settings::default());
        assert!(validate_ports(&disabled).is_ok());
        let enabled = parse_settings(
            &map(json!({"listen_port": 2222, "ssh_enabled": true})),
            &Settings::default(),
        );
        assert!(validate_ports(&enabled).is_err());
        let ok = parse_settings(
            &map(json!({"listen_port": 8080, "ssh_enabled": true})),
            &Settings::default(),
        );
        assert!(validate_ports(&ok).is_ok());
    }

    #[test]
    fn running_status_mentions_ssh_only_when_open() {
        let settings = Settings::default();
        let ip: Ipv4Addr = "100.64.0.1".parse().unwrap();
        let without = Phase::Running { ip, port: 8080, ssh_port: None };
        let text = render(&without, &settings);
        assert!(text.contains("http://100.64.0.1:8080/"));
        assert!(!text.contains("SSH"));
        let with = Phase::Running { ip, port: 8080, ssh_port: Some(22) };
        let text = render(&with, &settings);
        assert!(text.contains("SSH (Dropbear): ssh root@100.64.0.1."));
        let custom = Phase::Running { ip, port: 8080, ssh_port: Some(2222) };
        let text = render(&custom, &settings);
        assert!(text.contains("SSH (Dropbear): ssh -p 2222 root@100.64.0.1."));
        assert_eq!(ssh_command(ip, 22), "ssh root@100.64.0.1");
        assert_eq!(ssh_command(ip, 2222), "ssh -p 2222 root@100.64.0.1");
    }

    #[test]
    fn password_semantics_keep_secret_on_empty_and_clear_on_null() {
        let previous = Settings {
            auth_key: "tskey-auth-old".into(),
            ..Settings::default()
        };
        let kept = parse_settings(&map(json!({"auth_key": ""})), &previous);
        assert_eq!(kept.auth_key, "tskey-auth-old");
        let missing = parse_settings(&map(json!({})), &previous);
        assert_eq!(missing.auth_key, "tskey-auth-old");
        let cleared = parse_settings(&map(json!({"auth_key": null})), &previous);
        assert!(cleared.auth_key.is_empty());
        let replaced = parse_settings(&map(json!({"auth_key": "  tskey-auth-new  "})), &previous);
        assert_eq!(replaced.auth_key, "tskey-auth-new");
    }

    #[test]
    fn numbers_are_clamped_and_garbage_ignored() {
        let settings = parse_settings(
            &map(json!({
                "listen_port": 70000,
                "buffer_kib": 1,
                "max_conns": 1000
            })),
            &Settings::default(),
        );
        assert_eq!(settings.listen_port, 8080);
        assert_eq!(settings.buffer_kib, MIN_BUFFER_KIB);
        assert_eq!(settings.max_conns, MAX_CONNS_LIMIT);
    }

    #[test]
    fn hostname_is_sanitized() {
        assert_eq!(sanitize_hostname("  My_Station.Mini 2! "), "my-station-mini-2");
        assert_eq!(sanitize_hostname("---"), "");
        assert_eq!(sanitize_hostname("Дом"), "");
    }

    #[test]
    fn target_validation() {
        assert!(validate_target("127.0.0.1:8080").is_ok());
        assert!(validate_target("localhost:8088").is_ok());
        assert!(validate_target("[::1]:8080").is_ok());
        assert!(validate_target("127.0.0.1").is_err());
        assert!(validate_target(":8080").is_err());
        assert!(validate_target("127.0.0.1:0").is_err());
        assert!(validate_target("127.0.0.1:abc").is_err());
        assert!(validate_target("127.0.0.1 :8080").is_err());
    }

    #[test]
    fn only_target_change_does_not_restart_session() {
        let previous = Settings::default();
        let next = parse_settings(&map(json!({"target": "127.0.0.1:8088"})), &previous);
        assert_ne!(previous, next);
        assert!(same_session_fields(&previous, &next));
        let changed = parse_settings(&map(json!({"listen_port": 9090})), &previous);
        assert!(!same_session_fields(&previous, &changed));
    }
}
