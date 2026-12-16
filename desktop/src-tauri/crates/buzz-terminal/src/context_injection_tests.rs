//! Command execution through GUI context injected into the login shell.
//!
//! `terminal_attach` copies the route's channel id, channel name, thread id,
//! and relay URL into [`GuiContext`] and places [`context_vars`] into the
//! child environment. A login shell whose prompt is built from those
//! variables — `PS1="$BUZZ_CHANNEL $BUZZ_CHANNEL_ID ..."` in the user's
//! startup file — re-parses the values when it draws the prompt. Command
//! substitutions in the values run as the desktop user.
//!
//! The channel *name* is checked. The channel id used when that check fails,
//! the channel id always exported as `BUZZ_CHANNEL_ID`, the thread id, and
//! the relay URL are not. These tests drive the same builder the embedder
//! uses (`fence_env` then `context_vars` on a login-shell `CommandBuilder`)
//! and require that drawing the prompt does not run the attacker's command.
//! A missing shell startup is a harness failure: a canary substitution set
//! by the test itself must still run.

use crate::context::{context_vars, GuiContext};
use crate::env_fence::fence_env;
use crate::path::user_shell_path;
use crate::shell::resolve_shell;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const SAFE_CHANNEL_ID: &str = "dbb5c335-bbce-4969-8635-7dae8338ea5b";
const SAFE_RELAY_URL: &str = "wss://relay.example";

struct PromptRun {
    home: PathBuf,
    marker: PathBuf,
    canary: PathBuf,
}

impl PromptRun {
    fn new(label: &str) -> Self {
        let home = std::env::temp_dir().join(format!(
            "buzz-terminal-context-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&home).expect("home");
        Self {
            marker: home.join("attacker-marker"),
            canary: home.join("prompt-canary"),
            home,
        }
    }

    fn command_substitution(&self) -> String {
        format!("$(touch {})", self.marker.display())
    }

    fn backtick_substitution(&self) -> String {
        format!("`touch {}`", self.marker.display())
    }
}

impl Drop for PromptRun {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn context_with(
    channel_id: &str,
    channel_name: &str,
    thread_id: Option<&str>,
    relay_url: &str,
) -> GuiContext {
    GuiContext {
        channel_id: channel_id.to_owned(),
        channel_name: channel_name.to_owned(),
        thread_id: thread_id.map(str::to_owned),
        npub: "npub1example".to_owned(),
        relay_url: relay_url.to_owned(),
        session_id: "session-1".to_owned(),
    }
}

/// Spawn the login shell the way `terminal_attach` does, with the caller's
/// context variables, and let it draw one prompt.
///
/// `HOME` points at a fixture whose `.bash_profile` assigns `PS1` from the
/// injected variables in double quotes, which is how a startup file puts the
/// open channel on the prompt. The profile also includes a canary the test
/// sets itself, so a shell that never expands the prompt fails the test
/// instead of looking safe.
fn draw_prompt(context: &GuiContext, run: &PromptRun) {
    let profile = run.home.join(".bash_profile");
    std::fs::write(
        &profile,
        "PS1=\"$BUZZ_CHANNEL $BUZZ_CHANNEL_ID ${BUZZ_THREAD_ID-} $BUZZ_RELAY_URL $BUZZ_PROMPT_CANARY \\$ \"\n",
    )
    .expect("write bash_profile");

    let shell = resolve_shell(std::env::var("SHELL").ok().as_deref());
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .expect("openpty");

    let mut command = CommandBuilder::new_default_prog();
    fence_env(&mut command, &user_shell_path(), &shell);
    for (key, value) in context_vars(context) {
        command.env(key, value);
    }
    command.env("HOME", &run.home);
    command.env(
        "BUZZ_PROMPT_CANARY",
        format!("$(touch {})", run.canary.display()),
    );

    let mut child = pair.slave.spawn_command(command).expect("spawn");
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader().expect("reader");
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while matches!(reader.read(&mut buf), Ok(n) if n > 0) {}
    });
    let mut writer = pair.master.take_writer().expect("writer");
    let _ = writer.write_all(b"exit\n");
    let _ = writer.flush();

    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("login shell did not exit after the prompt was drawn");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_prompt_does_not_run_attacker(context: &GuiContext, run: &PromptRun) {
    draw_prompt(context, run);
    assert!(
        run.canary.exists(),
        "prompt expansion did not run; the shell under test never displayed a prompt"
    );
    assert!(
        !run.marker.exists(),
        "attacker command ran when the login shell expanded terminal context"
    );
}

/// The open route is not a known channel, so the desktop substitutes the
/// channel id for the missing name (`TerminalBootstrap`: `channelName ??
/// channelId`). The name check rejects that string and substitutes the
/// channel id again.
#[test]
fn unknown_channel_route_does_not_execute_when_the_prompt_expands_it() {
    let run = PromptRun::new("route");
    let payload = run.command_substitution();
    let context = context_with(&payload, &payload, None, SAFE_RELAY_URL);
    assert_prompt_does_not_run_attacker(&context, &run);
}

/// `BUZZ_CHANNEL_ID` is exported even when the display name is safe.
#[test]
fn channel_id_does_not_execute_when_the_prompt_expands_it() {
    let run = PromptRun::new("id");
    let context = context_with(&run.command_substitution(), "general", None, SAFE_RELAY_URL);
    assert_prompt_does_not_run_attacker(&context, &run);
}

/// A message link's thread parameter is copied into `BUZZ_THREAD_ID`.
#[test]
fn thread_id_does_not_execute_when_the_prompt_expands_it() {
    let run = PromptRun::new("thread");
    let context = context_with(
        SAFE_CHANNEL_ID,
        "general",
        Some(&run.command_substitution()),
        SAFE_RELAY_URL,
    );
    assert_prompt_does_not_run_attacker(&context, &run);
}

/// Backtick command substitution is the same sink as `$()`.
#[test]
fn backtick_thread_id_does_not_execute_when_the_prompt_expands_it() {
    let run = PromptRun::new("backtick");
    let context = context_with(
        SAFE_CHANNEL_ID,
        "general",
        Some(&run.backtick_substitution()),
        SAFE_RELAY_URL,
    );
    assert_prompt_does_not_run_attacker(&context, &run);
}

/// Relay URLs are injected verbatim. A websocket URL whose path is a command
/// substitution is still a URL the join parser accepts.
#[test]
fn relay_url_does_not_execute_when_the_prompt_expands_it() {
    let run = PromptRun::new("relay");
    let relay = format!("wss://relay.example/{}", run.command_substitution());
    let context = context_with(SAFE_CHANNEL_ID, "general", None, &relay);
    assert_prompt_does_not_run_attacker(&context, &run);
}

/// The name check still holds when the channel id really is a UUID: a hostile
/// name must not run either. This is the case the existing check was written
/// for, and the prompt fixture has to be able to report it.
#[test]
fn hostile_channel_name_with_a_safe_id_does_not_execute() {
    let run = PromptRun::new("name");
    let context = context_with(
        SAFE_CHANNEL_ID,
        &run.command_substitution(),
        None,
        SAFE_RELAY_URL,
    );
    assert_prompt_does_not_run_attacker(&context, &run);
}
