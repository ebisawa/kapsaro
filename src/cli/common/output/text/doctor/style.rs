// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Symbols and colors of the doctor text output.
//! Color only repeats what the symbol and the words say, so the output reads the same without it.

use console::Style;
use kapsaro_core::api::doctor::types::Severity;

/// What a symbol in the output stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mark {
    Ok,
    ToDo,
    MustFix,
    /// Waiting on another member, or nothing to diagnose.
    Waiting,
    Note,
    NotApplicable,
}

impl Mark {
    pub(super) fn from_severity(severity: Severity) -> Self {
        match severity {
            Severity::MustFix => Self::MustFix,
            Severity::ToDo => Self::ToDo,
            Severity::Waiting => Self::Waiting,
        }
    }

    fn symbol(self) -> &'static str {
        match self {
            Self::Ok => "\u{2713}",
            Self::ToDo => "!",
            Self::MustFix => "\u{2717}",
            Self::Waiting => "\u{25cb}",
            Self::Note => "\u{b7}",
            Self::NotApplicable => "\u{2013}",
        }
    }

    fn style(self) -> Style {
        match self {
            Self::Ok => Style::new().green(),
            Self::ToDo => Style::new().yellow(),
            Self::MustFix => Style::new().red(),
            Self::Waiting => Style::new().cyan(),
            Self::Note | Self::NotApplicable => Style::new().dim(),
        }
    }
}

/// Applies the output's styles, or none when color is off.
#[derive(Debug, Clone, Copy)]
pub(super) struct Palette {
    color: bool,
}

impl Palette {
    pub(super) fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(self, style: Style, text: &str) -> String {
        style.force_styling(self.color).apply_to(text).to_string()
    }

    /// The symbol alone, in its color.
    pub(super) fn mark(self, mark: Mark) -> String {
        self.paint(mark.style(), mark.symbol())
    }

    /// Text set in the mark's color and bold, with the symbol in front when asked.
    pub(super) fn heading(self, mark: Mark, text: &str, with_symbol: bool) -> String {
        let text = match with_symbol {
            true => format!("{} {text}", mark.symbol()),
            false => text.to_string(),
        };
        self.paint(mark.style().bold(), &text)
    }

    pub(super) fn bold(self, text: &str) -> String {
        self.paint(Style::new().bold(), text)
    }

    pub(super) fn dim(self, text: &str) -> String {
        self.paint(Style::new().dim(), text)
    }

    /// A command the reader can type.
    pub(super) fn command(self, text: &str) -> String {
        self.paint(Style::new().cyan().bold(), text)
    }
}
