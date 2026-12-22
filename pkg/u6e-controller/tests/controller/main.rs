//! The controller against fake agents on loopback. Each test starts its own
//! controller (in-process, or the binary when only its log can show the
//! result) on ports of its own (`harness`), and speaks the link to it with
//! u6e-proto alone: a blocking rustls client, the framing and the messages
//! (`agent`). Its web listener is asked as a page asks it (`web`), its local
//! socket as root's commands ask it (`local`), and its images are staged by a
//! stand-in (`FakeStage`) that logs what it is asked to stage. One program, a
//! file for each subject.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, path::PathBuf};

use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};
use tokio_rustls::rustls::ClientConnection;
use tokio_rustls::rustls::pki_types::ServerName;
use tungstenite::client::IntoClientRequest;
use tungstenite::{HandshakeError, Message};
use u6e_controller::agents::Timing;
use u6e_controller::config::Config;
use u6e_controller::images::Kept;
use u6e_controller::local;
use u6e_controller::names::Resolve;
use u6e_controller::spectrum::Limits;
use u6e_controller::stage::{Log, Stage, Staged, Target};
use u6e_controller::state::{FLOWS_IDLE, FLOWS_WATCHED, TICK_IDLE, TICK_WATCHED, Waiter};
use u6e_controller::{Controller, start};
use u6e_proto::PROTOCOL;
use u6e_proto::config::{self, config_sha256};
use u6e_proto::frame::{decode_frame, frame_body, write_frame};
use u6e_proto::msg::{
    AgentMsg, BLOCKS_MAX, Band, BeaconMode, BeaconReport, Binding, Bss, ClientFlows, CommandKind,
    CommandResult, ConfigApplied, CtlMsg, Event, EventKind, FieldDelta, Flow, Flows, Guard,
    GuardConfig, HeardBss, Hello, MdnsAddr, MdnsDevice, MdnsOffer, MdnsQuery, Measure,
    MeasureReport, Measurement, Mechanism, Radio, RadioApplied, RadioConfig, RateMode, Services,
    SignedConfig, Snapshot, SnapshotDelta, SpectrumFrame, SpeedTestReport, Station, StationCaps,
    Temp, Violation,
};
use u6e_proto::speedtest::{CHUNK, Chunks};
use u6e_proto::testing::{HELLO_V0, TestDir};
use u6e_proto::tls::{self, Identity};
use u6e_proto::{mac, speedtest, version};

mod actions;
mod agent;
#[path = "../common/bao.rs"]
mod bao;
mod captures;
mod clients;
mod configs;
mod flows;
mod harness;
#[path = "../common/https.rs"]
mod https;
#[path = "../common/keys.rs"]
mod keys;
mod link;
mod mac_auth;
mod mtls;
#[path = "../common/plain.rs"]
mod plain;
mod rf;
mod rollouts;
mod scans;
mod speedtests;
mod ui;
mod web;

use agent::*;
use configs::*;
use harness::*;
use https::header;
use keys::{KEY_AP1, KEY_AP2, KEY_CONTROLLER, KEY_SIGNING};
use web::*;
