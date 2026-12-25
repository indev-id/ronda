//! Ronda watches the open-source software you run.
//!
//! The binary in `main.rs` is a thin shell around this library:
//! [`config`] describes what to watch, [`repository`] and [`detect`] find out what
//! your own repositories use, [`scan`] collects facts from
//! [`sources`], [`analysis`] turns them into a [`model::Report`], [`urgency`] judges what
//! can wait, [`plan`] says what
//! to do about it, [`history`] what changed, [`event`] decides what to send, and [`notify`] and [`render`] present it.

pub mod add;
pub mod analysis;
pub mod autostart;
pub mod cache;
pub mod catalog;
pub mod cli;
pub mod config;
pub mod detect;
pub mod event;
pub mod group;
pub mod history;
pub mod http;
pub mod model;
pub mod notify;
pub mod npm_range;
pub mod package;
pub mod plan;
pub mod render;
pub mod repository;
pub mod scan;
pub mod sources;
pub mod state;
pub mod urgency;
pub mod version;
pub mod watch;
