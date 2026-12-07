//! Terminal setup/teardown and the event loop. The only module that touches the real terminal.
//!
//! The release profile sets `panic = "abort"`, so unwinding never runs destructors: the panic
//! hook restores the terminal *before* the default hook prints and the process aborts. The hook
//! is installed before raw mode is entered. Normal and error returns restore via [`Restore`].

use std::io;
use std::sync::Once;

use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::cursor::Show;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};

use crate::app::{App, Effect, perform};
use crate::data::Host;
use crate::view;

/// Best effort; safe to call more than once and when the terminal was never set up.
pub fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
}

fn install_panic_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            prev(info);
        }));
    });
}

/// Restores the terminal when dropped (normal return and `?` error paths).
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        restore_terminal();
    }
}

/// Run the interactive UI until the user quits. Loads data before touching the terminal, so a
/// broken state directory is reported as a normal CLI error.
pub fn run(host: &mut dyn Host) -> anyhow::Result<()> {
    let mut app = App::new(host.load()?);
    install_panic_hook();
    let _restore = Restore;
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    term.clear()?;
    while !app.quit {
        term.draw(|f| view::draw(f, &app))?;
        match event::read()? {
            Event::Key(k) if k.kind != KeyEventKind::Release => {
                for eff in app.handle_key(k) {
                    if eff != Effect::Quit {
                        // show the "working..." status before a blocking host call
                        term.draw(|f| view::draw(f, &app))?;
                    }
                    perform(host, &mut app, eff);
                }
            }
            // the next draw re-reads the size; nothing else to do
            Event::Resize(..) => {}
            _ => {}
        }
    }
    Ok(())
}
