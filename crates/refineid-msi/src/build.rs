// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The package description and the code that writes it to a database.

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;
use std::path::Path;

use refineid_stamp::Stamp;
use sha1::{Digest as _, Sha1};

use crate::cabinet::{self, CabinetError, Member};
use crate::guid::Guid;
use crate::handle::{Database, MsiError, Record, SummaryValue};
use crate::schema;

/// The cabinet holding the payload, embedded as a database stream.
const CABINET_NAME: &str = "payload.cab";
/// Component holding the Card Module itself.
const COMPONENT_FILE: &str = "MinidriverDll";
/// The component holding the per-user agent.
const COMPONENT_AGENT: &str = "AgentExe";
/// The native PKCS#11 library, loaded by explicit path from Program Files.
const COMPONENT_PKCS11: &str = "Pkcs11Dll";
/// The Program Files directory of the machine's own architecture.
const PROGRAM_FILES_DIRECTORY: &str = "ProgramFiles64Folder";
/// The product's directory under Program Files; only administrators write
/// there, which is what the key storage provider's image check rests on.
const PRODUCT_DIRECTORY: &str = "RefineIDFolder";
/// The product directory's name on disk: the provider's
/// `refineid_agent_pipe::identity::installed_agent_image` looks here.
const PRODUCT_DIRECTORY_NAME: &str = "RefineID";
/// Component holding the card registrations.
const COMPONENT_REGISTRY: &str = "CardRegistration";
/// Component holding the Plug and Play driver package, beside the agent.
const COMPONENT_DRIVER_PACKAGE: &str = "CardDriverPackage";
/// The package's single feature.
const FEATURE: &str = "Main";
/// Standard directory property for the native system directory.
const SYSTEM_DIRECTORY: &str = "System64Folder";
/// Property set when an older package is found.
const OLDER_VERSION: &str = "OLDERVERSIONBEINGUPGRADED";
/// Property set when a newer package is found.
const NEWER_VERSION: &str = "NEWERVERSIONDETECTED";
/// The lowest product version, the bottom of the removing upgrade range.
const LOWEST_VERSION: &str = "0.0.0";
/// The properties the client passes to the elevated installation: the
/// related products `FindRelatedProducts` found. Without this list an
/// installation started from a user's session would find the older product
/// and not remove it.
const SECURE_CUSTOM_PROPERTIES: &str = "OLDERVERSIONBEINGUPGRADED;NEWERVERSIONDETECTED";
/// Standard directory property for `ProgramData`.
const COMMON_APP_DATA_DIRECTORY: &str = "CommonAppDataFolder";
/// Prefix of the directory keys of folders under `ProgramData` that
/// installations outside the package left.
const STRAY_FOLDER_PREFIX: &str = "StrayFolder";
/// Prefix of the `RemoveFile` keys.
const REMOVE_FILE_PREFIX: &str = "RemoveStray";
/// The `RemoveFile` key that replaces a Card Module copy in the system
/// directory.
const REMOVE_CARD_MODULE_COPY: &str = "RemoveCardModuleCopy";
/// Replace an older, manually deployed PKCS#11 library on install.
const REMOVE_PKCS11_COPY: &str = "RemovePkcs11Copy";
/// Prefix of the `RemoveRegistry` keys.
const REMOVE_REGISTRY_PREFIX: &str = "RemoveStrayKey";
/// Prefix of the `Registry` keys of the rows that remove an owned key whole.
const OWNED_KEY_PREFIX: &str = "OwnedKey";
/// The separator of the folders in a path relative to `ProgramData`.
const PATH_SEPARATOR: char = '\\';
/// The longest stem of an 8.3 name.
const SHORT_STEM_LENGTH: usize = 8;
/// The longest extension of an 8.3 name.
const SHORT_EXTENSION_LENGTH: usize = 3;
/// `msidbFileAttributesVital`.
const FILE_VITAL: i32 = 512;

/// The processor architecture a package targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    /// 64-bit x86.
    X64,
    /// 64-bit Arm.
    Arm64,
}

impl Architecture {
    /// The summary information template, which Windows Installer checks
    /// before it will install a package on a machine.
    const fn template(self) -> &'static str {
        match self {
            Self::X64 => "x64;1033",
            Self::Arm64 => "Arm64;1033",
        }
    }

    /// The name used in output file names and on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }
}

/// The project's `YY.M.D.HHMM` calendar version: the UTC day and the time
/// of day as one number, `hour * 100 + minute`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(Stamp);

/// A version string was not a usable `YY.M.D.HHMM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionParseError;

impl fmt::Display for VersionParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected YY.M.D.HHMM with month 1-12, day 1-31, and a time of day 0-2359")
    }
}

/// Minutes in an hour.
const MINUTES_PER_HOUR: u32 = 60;
/// Minutes in a day.
const MINUTES_PER_DAY: u32 = 24 * MINUTES_PER_HOUR;
/// The slots a day is divided into for the build field, one per 86.4 s.
const SLOTS_PER_DAY: u32 = 1000;
/// The factor that places the day before the slot in the build field.
const DAY_PLACE: u32 = 1000;

impl std::error::Error for VersionParseError {}

impl Version {
    /// Parses the canonical four-component form, as stored in `VERSION`.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is not four numbers in range.
    pub fn parse(text: &str) -> Result<Self, VersionParseError> {
        Stamp::parse(text).map(Self).ok_or(VersionParseError)
    }

    /// The validated calendar stamp shared by the INF and executable files.
    #[must_use]
    pub const fn stamp(self) -> Stamp {
        self.0
    }

    /// Projects onto the three fields Windows Installer actually compares.
    ///
    /// `ProductVersion` has no fourth field, and a fourth is ignored during
    /// upgrade detection, so the day and the time are folded into the build
    /// field as `day * 1000 + slot`, where the slot is the minute of the day
    /// scaled to 0 to 999. The largest value, 31999, stays inside the 65535
    /// limit, and the order is kept: within a month the build field rises
    /// with the day and then the time, and across a month or year boundary
    /// the higher fields carry the comparison. A slot is 1.44 minutes, so
    /// two builds of the same day get distinct versions when they are at
    /// least two minutes apart; adjacent minutes may share a slot.
    #[must_use]
    pub fn product_version(self) -> ProductVersion {
        let (year, month, day) = self.0.date();
        let minute_of_day = u32::from(self.0.minute_of_day());
        let slot = minute_of_day * SLOTS_PER_DAY / MINUTES_PER_DAY;
        // The slot is below 1000 and the day below 32, so the fold is below
        // 32000 and fits the field; the bound is kept for a value that is
        // never reached.
        let build = u16::try_from(u32::from(day) * DAY_PLACE + slot).unwrap_or(u16::MAX);
        ProductVersion {
            major: year,
            minor: month,
            build,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The three-field version written into the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProductVersion {
    /// Major field.
    pub major: u8,
    /// Minor field.
    pub minor: u8,
    /// Build field, carrying both the day and the slot of the day.
    pub build: u16,
}

impl fmt::Display for ProductVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.build)
    }
}

/// A file the package installs.
#[derive(Debug, Clone, Copy)]
pub struct SystemFile<'a> {
    /// Identifier used as the `File` key and as the name inside the cabinet.
    pub key: &'a str,
    /// The installed file name.
    pub name: &'a str,
    /// Path to the built file on disk.
    pub source: &'a Path,
}

/// The Plug and Play driver package that names the cards in Device
/// Manager: its INF and the signed catalog the INF names. Both install
/// beside the agent, where the Card Module's install action finds them.
#[derive(Debug, Clone, Copy)]
pub struct DriverPackage<'a> {
    /// The INF.
    pub inf: SystemFile<'a>,
    /// The signed catalog.
    pub catalog: SystemFile<'a>,
}

/// The data written to a registry value.
#[derive(Debug, Clone, Copy)]
pub enum RegistryData<'a> {
    /// A `REG_SZ` value.
    Text(&'a str),
    /// A `REG_BINARY` value.
    Binary(&'a [u8]),
}

/// One value under `HKEY_LOCAL_MACHINE`.
#[derive(Debug, Clone, Copy)]
pub struct RegistryValue<'a> {
    /// Subkey path, without the root.
    pub key: &'a str,
    /// Value name.
    pub name: &'a str,
    /// Value data.
    pub data: RegistryData<'a>,
}

/// When the installer calls an entry point.
#[derive(Debug, Clone, Copy)]
pub enum Schedule<'a> {
    /// On install and repair, after the files are in place. On a first
    /// installation the installer records `rollback_entry_point` before it
    /// calls the action; an installation that rolls back after the action
    /// ran calls that function, with the files still on disk.
    Install {
        /// The exported function that reverses the action.
        rollback_entry_point: &'a str,
    },
    /// On install and repair, after the files are in place, with no undo:
    /// an installation that rolls back leaves what the action did.
    InstallWithoutUndo,
    /// On the first installation of this package's product code, a new
    /// one or an upgrade, after the files are in place and before the
    /// registry values are written; with no undo. A repair does not run
    /// it.
    FirstInstall,
    /// On uninstall, before the files go.
    Uninstall,
}

/// What installations outside the package left, which the package removes
/// when it installs. A copy of the Card Module in the system directory is
/// always replaced, whatever its dates say.
#[derive(Debug, Clone, Copy)]
pub struct Strays<'a> {
    /// Files under `ProgramData`, as paths relative to it with `\`
    /// between folders. Each goes with the folders above it that are left
    /// empty.
    pub program_data_files: &'a [&'a str],
    /// Keys under `HKEY_LOCAL_MACHINE`, removed with every value and
    /// subkey.
    pub machine_keys: &'a [&'a str],
}

/// An entry point of the installed module that the installer calls with
/// elevation.
#[derive(Debug, Clone, Copy)]
pub struct CustomAction<'a> {
    /// Action name, unique within the package.
    pub name: &'a str,
    /// The exported function, with the Windows Installer custom action
    /// signature.
    pub entry_point: &'a str,
    /// When the installer calls it.
    pub schedule: Schedule<'a>,
}

/// Prefix of the action name under which an install action's undo is
/// written.
const ROLLBACK_PREFIX: &str = "Rollback";
/// Sequence condition for actions that run on install and repair.
const INSTALL_CONDITION: &str = "NOT REMOVE~=\"ALL\"";
/// Sequence condition for actions that run on uninstall.
const UNINSTALL_CONDITION: &str = "REMOVE~=\"ALL\"";
/// Sequence condition for the rollback of an install action: a first
/// installation only. A repair runs the install action over a registration
/// that was already there, so its rollback leaves that registration alone.
const FIRST_INSTALL_CONDITION: &str = "NOT Installed";

/// One `CustomAction` row with its `InstallExecuteSequence` row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CustomActionRow<'a> {
    /// The `Action` key of both rows.
    action: String,
    /// The `Type` column.
    kind: i32,
    /// The `Target` column: the exported function.
    entry_point: &'a str,
    /// The sequence `Condition` column.
    condition: &'static str,
    /// The `Sequence` column.
    sequence: i32,
}

/// Lays out the custom actions in execution order: uninstall ones before
/// the files go, install ones after they are in place, each install action
/// immediately preceded by its rollback action, which a first installation
/// records.
fn custom_action_rows<'a>(actions: &[CustomAction<'a>]) -> Vec<CustomActionRow<'a>> {
    let mut rows = Vec::new();
    let mut next_install = schema::INSTALL_ACTION_SEQUENCE;
    let mut next_uninstall = schema::UNINSTALL_ACTION_SEQUENCE;
    for action in actions {
        match action.schedule {
            Schedule::Install {
                rollback_entry_point,
            } => {
                next_install += 1;
                rows.push(CustomActionRow {
                    action: format!("{ROLLBACK_PREFIX}{}", action.name),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_ROLLBACK,
                    entry_point: rollback_entry_point,
                    condition: FIRST_INSTALL_CONDITION,
                    sequence: next_install,
                });
                next_install += 1;
                rows.push(CustomActionRow {
                    action: action.name.to_owned(),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                    entry_point: action.entry_point,
                    condition: INSTALL_CONDITION,
                    sequence: next_install,
                });
            }
            Schedule::InstallWithoutUndo => {
                next_install += 1;
                rows.push(CustomActionRow {
                    action: action.name.to_owned(),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                    entry_point: action.entry_point,
                    condition: INSTALL_CONDITION,
                    sequence: next_install,
                });
            }
            Schedule::FirstInstall => {
                next_install += 1;
                rows.push(CustomActionRow {
                    action: action.name.to_owned(),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                    entry_point: action.entry_point,
                    condition: FIRST_INSTALL_CONDITION,
                    sequence: next_install,
                });
            }
            Schedule::Uninstall => {
                next_uninstall += 1;
                rows.push(CustomActionRow {
                    action: action.name.to_owned(),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                    entry_point: action.entry_point,
                    condition: UNINSTALL_CONDITION,
                    sequence: next_uninstall,
                });
            }
        }
    }
    rows
}

/// Everything needed to produce one architecture's package.
#[derive(Debug, Clone, Copy)]
pub struct Package<'a> {
    /// Name shown in Installed Apps.
    pub product_name: &'a str,
    /// Publisher shown in Installed Apps.
    pub manufacturer: &'a str,
    /// One-line description recorded in the package summary.
    pub description: &'a str,
    /// Product version, which drives upgrade detection.
    pub version: Version,
    /// The only authored identifier. Every other GUID derives from it, so it
    /// must never change for this product.
    pub upgrade_code: Guid,
    /// Target architecture.
    pub architecture: Architecture,
    /// The Card Module.
    pub file: SystemFile<'a>,
    /// The per-user agent, installed under Program Files and started at
    /// every sign-in.
    pub agent: SystemFile<'a>,
    /// The Firefox / NSS module, installed beside the agent.
    pub pkcs11: SystemFile<'a>,
    /// The driver package, installed beside the agent, when one is
    /// supplied.
    pub driver_package: Option<DriverPackage<'a>>,
    /// Registry values binding the module to supported cards.
    pub registry: &'a [RegistryValue<'a>],
    /// Keys under `HKEY_LOCAL_MACHINE` the package owns whole: on
    /// uninstall each goes with every value and subkey, whoever wrote them.
    pub owned_keys: &'a [String],
    /// What installations outside the package left.
    pub strays: Strays<'a>,
    /// Entry points of the module the installer calls.
    pub custom_actions: &'a [CustomAction<'a>],
}

/// Building a package failed.
#[derive(Debug)]
pub enum BuildError {
    /// A Windows Installer call failed.
    Msi(MsiError),
    /// The cabinet could not be built.
    Cabinet(CabinetError),
    /// A payload file could not be read.
    Io(std::io::Error),
    /// The package description is not installable as written.
    Invalid(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Msi(error) => write!(f, "{error}"),
            Self::Cabinet(error) => write!(f, "{error}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Invalid(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for BuildError {}

impl From<MsiError> for BuildError {
    fn from(error: MsiError) -> Self {
        Self::Msi(error)
    }
}

impl From<CabinetError> for BuildError {
    fn from(error: CabinetError) -> Self {
        Self::Cabinet(error)
    }
}

impl From<std::io::Error> for BuildError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Encodes registry data the way the `Registry` table expects it.
///
/// A leading `#x` marks hexadecimal binary; plain text is stored as written.
fn encode_registry(data: RegistryData<'_>) -> String {
    match data {
        RegistryData::Text(text) => text.to_owned(),
        RegistryData::Binary(bytes) => {
            let mut encoded = String::new();
            encoded.push_str("#x");
            for byte in bytes {
                // Writing into a String cannot fail.
                let _ = write!(encoded, "{byte:02x}");
            }
            encoded
        }
    }
}

/// The `Registry` table key for the value at `index`.
///
/// The first one is also the registry component's key path, so both places
/// must agree on how it is spelled.
fn registry_identifier(index: usize) -> String {
    format!("Registry{index}")
}

/// Derives an 8.3 name for a file whose real name is longer.
///
/// Windows Installer wants a short name alongside the long one. The payload
/// is a single known file, so a deterministic truncation is sufficient and
/// avoids carrying a collision table for names that do not exist.
fn short_name(name: &str) -> String {
    const EXTENSION_LIMIT: usize = 3;
    // DOS 8.3 file names in the MSI File table.
    const STEM_LIMIT: usize = 8;
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let squeeze = |text: &str, limit: usize| -> String {
        text.chars()
            .filter(char::is_ascii_alphanumeric)
            .take(limit)
            .collect::<String>()
            .to_uppercase()
    };
    let stem = squeeze(stem, STEM_LIMIT);
    let extension = squeeze(extension, EXTENSION_LIMIT);
    if extension.is_empty() {
        stem
    } else {
        format!("{stem}.{extension}")
    }
}

fn insert(database: &Database, sql: &str, values: &[Value<'_>]) -> Result<(), BuildError> {
    let mut record = Record::new(u32::try_from(values.len()).unwrap_or(u32::MAX))?;
    for (index, value) in values.iter().enumerate() {
        let field = u32::try_from(index + 1).unwrap_or(u32::MAX);
        match value {
            Value::Text(text) => record.set_string(field, text)?,
            Value::Integer(number) => record.set_integer(field, *number)?,
            Value::Stream(path) => record.set_stream(field, path)?,
        }
    }
    database.execute_with(sql, &record)?;
    Ok(())
}

/// A bound parameter.
enum Value<'a> {
    Text(&'a str),
    Integer(i32),
    Stream(&'a Path),
}

fn sequence_rows(
    database: &Database,
    table: &str,
    rows: &[schema::SequencedAction],
) -> Result<(), BuildError> {
    let sql = format!("INSERT INTO `{table}` (`Action`,`Condition`,`Sequence`) VALUES (?,?,?)");
    for (action, condition, order) in rows {
        insert(
            database,
            &sql,
            &[
                Value::Text(action),
                Value::Text(condition.unwrap_or_default()),
                Value::Integer(*order),
            ],
        )?;
    }
    Ok(())
}

/// Writes `package` to `output`, replacing any existing file.
///
/// `scratch` holds the cabinet while it is built; it is created if missing.
///
/// # Errors
///
/// Returns an error if the description is not installable, the payload
/// cannot be read, the cabinet cannot be built, or any database write fails.
pub fn build(package: &Package<'_>, output: &Path, scratch: &Path) -> Result<(), BuildError> {
    const READ_ONLY_RECOMMENDED: i32 = 2;
    const COMPRESSED_SOURCE: i32 = 2;
    const INSTALLER_5: i32 = 500;
    const PID_DOC_SECURITY: u32 = 19;
    const PID_APPNAME: u32 = 18;
    const PID_WORDCOUNT: u32 = 15;
    const PID_PAGECOUNT: u32 = 14;
    const PID_REVNUMBER: u32 = 9;
    const PID_TEMPLATE: u32 = 7;
    const PID_COMMENTS: u32 = 6;
    const PID_KEYWORDS: u32 = 5;
    const PID_AUTHOR: u32 = 4;
    const PID_SUBJECT: u32 = 3;
    // Windows Installer SDK, Summary Information Stream property IDs (propidl.h).
    const PID_TITLE: u32 = 2;
    if package.registry.is_empty() {
        return Err(BuildError::Invalid(
            "the package must register at least one card, or nothing binds the module".to_owned(),
        ));
    }
    let payload = payload(package)?;
    let members: Vec<Member<'_>> = payload
        .iter()
        .map(|entry| Member {
            source: entry.file.source,
            key: entry.file.key,
        })
        .collect();
    let cabinet = cabinet::build(scratch, CABINET_NAME, &members)?;

    // Two builds with the same stamp but different files are different
    // products, so the later one replaces the earlier; the same files give
    // the same codes again.
    let digest = payload_digest(&payload)?;
    let product_code = package
        .upgrade_code
        .derive(&format!("ProductCode/{}/{digest}", package.version));
    // A package code identifies one built image, so it varies with the
    // architecture as well as the version and the files.
    let package_code = package.upgrade_code.derive(&format!(
        "PackageCode/{}/{}/{digest}",
        package.version,
        package.architecture.name()
    ));
    // The database carries the three-field projection, because that is what
    // Windows Installer compares; the full YY.M.D.HHMM stays in the derived
    // identifiers and the file name so a rebuilt package is still distinct.
    let version = package.version.product_version().to_string();

    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let database = Database::create(output)?;

    for statement in schema::TABLES {
        database.execute(statement)?;
    }

    let upgrade_code = package.upgrade_code.to_string();
    write_identity(
        &database,
        package,
        &product_code.to_string(),
        &version,
        &upgrade_code,
    )?;
    write_layout(&database, package)?;
    write_payload(&database, &payload, &cabinet)?;
    write_registry(&database, package)?;
    write_strays(&database, package)?;

    // Use the same image as the install actions. The embedded
    // copy is available before InstallValidate, even on a clean machine.
    insert(
        &database,
        "INSERT INTO `MsiEmbeddedUI` (`MsiEmbeddedUI`,`FileName`,`Attributes`,`MessageFilter`,`Data`) VALUES (?,?,?,?,?)",
        &[
            Value::Text("RefineIDFilesInUse"),
            Value::Text("refineid_ui.dll"),
            Value::Integer(schema::EMBEDDED_UI),
            Value::Integer(schema::UI_MESSAGES),
            Value::Stream(package.file.source),
        ],
    )?;
    write_custom_actions(&database, package)?;
    write_upgrade_rules(&database, package, &upgrade_code, &version)?;
    write_sequences(&database)?;

    let package_code_text = package_code.to_string();

    database.write_summary_information(&[
        (PID_TITLE, SummaryValue::Text("Installation Database")),
        (PID_SUBJECT, SummaryValue::Text(package.product_name)),
        (PID_AUTHOR, SummaryValue::Text(package.manufacturer)),
        (
            PID_KEYWORDS,
            SummaryValue::Text("Installer,MSI,Smart Card,Minidriver"),
        ),
        (PID_COMMENTS, SummaryValue::Text(package.description)),
        (
            PID_TEMPLATE,
            SummaryValue::Text(package.architecture.template()),
        ),
        (PID_REVNUMBER, SummaryValue::Text(&package_code_text)),
        // Windows Installer 5.0, which every supported Windows provides.
        (PID_PAGECOUNT, SummaryValue::Integer(INSTALLER_5)),
        // The payload is compressed inside the package.
        (PID_WORDCOUNT, SummaryValue::Integer(COMPRESSED_SOURCE)),
        (PID_APPNAME, SummaryValue::Text("refineid-msi")),
        // Read-only recommended.
        (
            PID_DOC_SECURITY,
            SummaryValue::Integer(READ_ONLY_RECOMMENDED),
        ),
    ])?;

    database.commit()?;
    let _ = std::fs::remove_file(&cabinet);
    Ok(())
}

/// Writes the product identity Windows uses to track the installation.
fn write_identity(
    database: &Database,
    package: &Package<'_>,
    product_code: &str,
    version: &str,
    upgrade_code: &str,
) -> Result<(), BuildError> {
    let properties: &[(&str, &str)] = &[
        ("ProductCode", product_code),
        ("ProductName", package.product_name),
        ("ProductVersion", version),
        ("ProductLanguage", "1033"),
        ("Manufacturer", package.manufacturer),
        ("UpgradeCode", upgrade_code),
        ("SecureCustomProperties", SECURE_CUSTOM_PROPERTIES),
        // Per-machine: the module lands in a system directory.
        ("ALLUSERS", "1"),
        // Keep Restart Manager's file detection without closing browsers.
        // Disable would force a slow legacy scan in each InstallValidate.
        ("MSIRESTARTMANAGERCONTROL", "DisableShutdown"),
        ("REBOOT", "ReallySuppress"),
        // There are no optional features, so offer no Change button.
        ("ARPNOMODIFY", "1"),
    ];
    for (name, value) in properties {
        insert(
            database,
            "INSERT INTO `Property` (`Property`,`Value`) VALUES (?,?)",
            &[Value::Text(name), Value::Text(value)],
        )?;
    }
    Ok(())
}

/// Writes the directory, component, and feature rows the payload hangs from.
/// The directories the package installs into.
fn write_directories(database: &Database) -> Result<(), BuildError> {
    let directory_sql =
        "INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES (?,?,?)";
    insert(
        database,
        directory_sql,
        &[
            Value::Text("TARGETDIR"),
            Value::Text(""),
            Value::Text("SourceDir"),
        ],
    )?;
    insert(
        database,
        directory_sql,
        &[
            Value::Text(SYSTEM_DIRECTORY),
            Value::Text("TARGETDIR"),
            Value::Text("."),
        ],
    )?;
    insert(
        database,
        directory_sql,
        &[
            Value::Text(PROGRAM_FILES_DIRECTORY),
            Value::Text("TARGETDIR"),
            Value::Text("."),
        ],
    )?;
    insert(
        database,
        directory_sql,
        &[
            Value::Text(PRODUCT_DIRECTORY),
            Value::Text(PROGRAM_FILES_DIRECTORY),
            Value::Text(PRODUCT_DIRECTORY_NAME),
        ],
    )?;
    insert(
        database,
        directory_sql,
        &[
            Value::Text(COMMON_APP_DATA_DIRECTORY),
            Value::Text("TARGETDIR"),
            Value::Text("."),
        ],
    )?;
    Ok(())
}

/// One `Component` row: the component, its directory, its attributes and
/// its key path.
struct ComponentRow<'a> {
    component: &'static str,
    directory: &'static str,
    attributes: i32,
    key_path: &'a str,
}

/// The package's components, the driver package's when one is supplied.
fn component_rows<'a>(package: &Package<'a>, first_registry_key: &'a str) -> Vec<ComponentRow<'a>> {
    let mut rows = vec![
        ComponentRow {
            component: COMPONENT_FILE,
            directory: SYSTEM_DIRECTORY,
            attributes: schema::COMPONENT_64BIT,
            key_path: package.file.key,
        },
        ComponentRow {
            component: COMPONENT_AGENT,
            directory: PRODUCT_DIRECTORY,
            attributes: schema::COMPONENT_64BIT,
            key_path: package.agent.key,
        },
        ComponentRow {
            component: COMPONENT_PKCS11,
            directory: PRODUCT_DIRECTORY,
            attributes: schema::COMPONENT_64BIT,
            key_path: package.pkcs11.key,
        },
        ComponentRow {
            component: COMPONENT_REGISTRY,
            directory: SYSTEM_DIRECTORY,
            attributes: schema::COMPONENT_64BIT | schema::COMPONENT_REGISTRY_KEY_PATH,
            key_path: first_registry_key,
        },
    ];
    if let Some(driver) = package.driver_package {
        rows.push(ComponentRow {
            component: COMPONENT_DRIVER_PACKAGE,
            directory: PRODUCT_DIRECTORY,
            attributes: schema::COMPONENT_64BIT,
            key_path: driver.inf.key,
        });
    }
    rows
}

fn write_layout(database: &Database, package: &Package<'_>) -> Result<(), BuildError> {
    write_directories(database)?;

    let first_registry_key = registry_identifier(0);
    let rows = component_rows(package, &first_registry_key);
    for row in &rows {
        let component_id = package.upgrade_code.derive(row.component).to_string();
        insert(
            database,
            "INSERT INTO `Component` \
                (`Component`,`ComponentId`,`Directory_`,`Attributes`,`Condition`,`KeyPath`) \
                VALUES (?,?,?,?,?,?)",
            &[
                Value::Text(row.component),
                Value::Text(&component_id),
                Value::Text(row.directory),
                Value::Integer(row.attributes),
                Value::Text(""),
                Value::Text(row.key_path),
            ],
        )?;
    }

    insert(
        database,
        "INSERT INTO `Feature` \
            (`Feature`,`Feature_Parent`,`Title`,`Description`,`Display`,`Level`,`Directory_`,`Attributes`) \
            VALUES (?,?,?,?,?,?,?,?)",
        &[
            Value::Text(FEATURE),
            Value::Text(""),
            Value::Text(package.product_name),
            Value::Text(package.description),
            Value::Integer(1),
            Value::Integer(1),
            Value::Text(""),
            Value::Integer(0),
        ],
    )?;
    for row in &rows {
        insert(
            database,
            "INSERT INTO `FeatureComponents` (`Feature_`,`Component_`) VALUES (?,?)",
            &[Value::Text(FEATURE), Value::Text(row.component)],
        )?;
    }
    Ok(())
}

/// One installed file with the component that owns it. Its place in the
/// cabinet, and its `File` sequence, is its place in the list plus one.
struct PayloadEntry<'a> {
    file: SystemFile<'a>,
    component: &'static str,
    version: Option<Version>,
}

/// The single Translation emitted by the shared VERSIONINFO resource.
const IMAGE_LANGUAGE: &str = "1033";

/// The package's files in cabinet order.
fn payload<'a>(package: &Package<'a>) -> Result<Vec<PayloadEntry<'a>>, BuildError> {
    let mut entries = Vec::new();
    for (file, component) in [
        (package.file, COMPONENT_FILE),
        (package.agent, COMPONENT_AGENT),
        (package.pkcs11, COMPONENT_PKCS11),
    ] {
        let (version, language) = crate::handle::file_metadata(file.source)?;
        if version != package.version.to_string() || language != IMAGE_LANGUAGE {
            return Err(BuildError::Invalid(format!(
                "{} has version {version} and language {language}, expected {} and {IMAGE_LANGUAGE}",
                file.name, package.version
            )));
        }
        entries.push(PayloadEntry {
            file,
            component,
            version: Some(package.version),
        });
    }
    if let Some(driver) = package.driver_package {
        for file in [driver.inf, driver.catalog] {
            entries.push(PayloadEntry {
                file,
                component: COMPONENT_DRIVER_PACKAGE,
                version: None,
            });
        }
    }
    Ok(entries)
}

/// The SHA-1 of the payload files' contents in cabinet order, in
/// hexadecimal. It tells builds apart; it is not a security boundary.
fn payload_digest(payload: &[PayloadEntry<'_>]) -> Result<String, BuildError> {
    let mut hasher = Sha1::new();
    for entry in payload {
        hasher.update(std::fs::read(entry.file.source)?);
    }
    let mut digest = String::new();
    for byte in hasher.finalize() {
        // Writing into a String cannot fail.
        let _ = write!(digest, "{byte:02x}");
    }
    Ok(digest)
}

/// The size of the payload file at `path`.
fn file_size(path: &Path) -> Result<i32, BuildError> {
    i32::try_from(std::fs::metadata(path)?.len())
        .map_err(|_| BuildError::Invalid("the payload exceeds 2 GiB".to_owned()))
}

/// Writes the file rows and embeds the cabinet that carries them.
fn write_payload(
    database: &Database,
    payload: &[PayloadEntry<'_>],
    cabinet: &Path,
) -> Result<(), BuildError> {
    let mut last_sequence = 0;
    for (index, entry) in payload.iter().enumerate() {
        let file = &entry.file;
        let component = entry.component;
        let size = file_size(file.source)?;
        let version = entry.version.map(|stamp| stamp.to_string());
        let language = if version.is_some() {
            IMAGE_LANGUAGE
        } else {
            ""
        };
        let sequence = i32::try_from(index + 1)
            .map_err(|_| BuildError::Invalid("too many payload files".to_owned()))?;
        last_sequence = sequence;
        let file_name = format!("{}|{}", short_name(file.name), file.name);
        insert(
            database,
            "INSERT INTO `File` \
                (`File`,`Component_`,`FileName`,`FileSize`,`Version`,`Language`,`Attributes`,`Sequence`) \
                VALUES (?,?,?,?,?,?,?,?)",
            &[
                Value::Text(file.key),
                Value::Text(component),
                Value::Text(&file_name),
                Value::Integer(size),
                Value::Text(version.as_deref().unwrap_or_default()),
                Value::Text(language),
                Value::Integer(FILE_VITAL),
                Value::Integer(sequence),
            ],
        )?;
    }

    // A leading '#' names a stream inside the package rather than a file
    // beside it, which is what makes this a single-file installer.
    let embedded = format!("#{CABINET_NAME}");
    insert(
        database,
        "INSERT INTO `Media` \
            (`DiskId`,`LastSequence`,`DiskPrompt`,`Cabinet`,`VolumeLabel`,`Source`) \
            VALUES (?,?,?,?,?,?)",
        &[
            Value::Integer(1),
            Value::Integer(last_sequence),
            Value::Text(""),
            Value::Text(&embedded),
            Value::Text(""),
            Value::Text(""),
        ],
    )?;
    insert(
        database,
        "INSERT INTO `_Streams` (`Name`,`Data`) VALUES (?,?)",
        &[Value::Text(CABINET_NAME), Value::Stream(cabinet)],
    )?;
    Ok(())
}

/// Writes the card registrations that bind Windows to the Card Module.
fn write_registry(database: &Database, package: &Package<'_>) -> Result<(), BuildError> {
    for (index, value) in package.registry.iter().enumerate() {
        let identifier = registry_identifier(index);
        let data = encode_registry(value.data);
        insert(
            database,
            "INSERT INTO `Registry` \
                (`Registry`,`Root`,`Key`,`Name`,`Value`,`Component_`) VALUES (?,?,?,?,?,?)",
            &[
                Value::Text(&identifier),
                Value::Integer(schema::REGISTRY_ROOT_LOCAL_MACHINE),
                Value::Text(value.key),
                Value::Text(value.name),
                Value::Text(&data),
                Value::Text(COMPONENT_REGISTRY),
            ],
        )?;
    }
    for (index, key) in package.owned_keys.iter().enumerate() {
        let identifier = format!("{OWNED_KEY_PREFIX}{index}");
        insert(
            database,
            "INSERT INTO `Registry` \
                (`Registry`,`Root`,`Key`,`Name`,`Value`,`Component_`) VALUES (?,?,?,?,?,?)",
            &[
                Value::Text(&identifier),
                Value::Integer(schema::REGISTRY_ROOT_LOCAL_MACHINE),
                Value::Text(key),
                Value::Text(schema::REGISTRY_WHOLE_KEY),
                Value::Text(""),
                Value::Text(COMPONENT_REGISTRY),
            ],
        )?;
    }

    Ok(())
}

/// A folder under `ProgramData` that an installation outside the package
/// left: its `Directory` key, its parent's, and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StrayFolder {
    directory: String,
    parent: String,
    name: String,
}

/// One `RemoveFile` row: a file, or a folder when `name` is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoveFileRow {
    key: String,
    name: Option<String>,
    directory: String,
}

/// The `Directory` rows of the folders that hold `files`, and the
/// `RemoveFile` rows that remove each file and then each folder, deepest
/// first, as Windows Installer removes a folder only once it is empty.
fn stray_rows(files: &[&str]) -> (Vec<StrayFolder>, Vec<RemoveFileRow>) {
    let mut folders: BTreeMap<String, StrayFolder> = BTreeMap::new();
    let mut removals = Vec::new();
    for file in files {
        let mut parent = COMMON_APP_DATA_DIRECTORY.to_owned();
        let mut path = String::new();
        let mut parts: Vec<&str> = file.split(PATH_SEPARATOR).collect();
        let Some(name) = parts.pop() else { continue };
        for part in parts {
            path.push(PATH_SEPARATOR);
            path.push_str(part);
            let count = folders.len();
            let folder = folders.entry(path.clone()).or_insert_with(|| StrayFolder {
                directory: format!("{STRAY_FOLDER_PREFIX}{count}"),
                parent: parent.clone(),
                name: part.to_owned(),
            });
            parent.clone_from(&folder.directory);
        }
        removals.push(RemoveFileRow {
            key: format!("{REMOVE_FILE_PREFIX}{}", removals.len()),
            name: Some(long_file_name(name)),
            directory: parent,
        });
    }
    // The map orders a folder before the folders under it, so the reverse
    // removes the deepest first.
    for folder in folders.values().rev() {
        removals.push(RemoveFileRow {
            key: format!("{REMOVE_FILE_PREFIX}{}", removals.len()),
            name: None,
            directory: folder.directory.clone(),
        });
    }
    (folders.into_values().collect(), removals)
}

/// Whether `name` is already a valid 8.3 name, ignoring case.
fn fits_short_name(name: &str) -> bool {
    let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
    !stem.is_empty()
        && stem.len() <= SHORT_STEM_LENGTH
        && extension.len() <= SHORT_EXTENSION_LENGTH
        && !extension.contains('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// The `Filename` form of `name`: the name itself when it fits 8.3, else
/// `short|long`.
fn long_file_name(name: &str) -> String {
    if fits_short_name(name) {
        name.to_owned()
    } else {
        format!("{}|{name}", short_name(name))
    }
}

/// Remove previous DLL copies, stray files and folders under
/// `ProgramData`, and registry keys when the package installs.
fn write_strays(database: &Database, package: &Package<'_>) -> Result<(), BuildError> {
    let (folders, removals) = stray_rows(package.strays.program_data_files);
    for folder in &folders {
        insert(
            database,
            "INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES (?,?,?)",
            &[
                Value::Text(&folder.directory),
                Value::Text(&folder.parent),
                Value::Text(&long_file_name(&folder.name)),
            ],
        )?;
    }
    let remove_file_sql = "INSERT INTO `RemoveFile` \
        (`FileKey`,`Component_`,`FileName`,`DirProperty`,`InstallMode`) VALUES (?,?,?,?,?)";
    // Clean up copies left by development installs outside Windows Installer.
    for (key, component, name, directory) in [
        (
            REMOVE_CARD_MODULE_COPY,
            COMPONENT_FILE,
            package.file.name,
            SYSTEM_DIRECTORY,
        ),
        (
            REMOVE_PKCS11_COPY,
            COMPONENT_PKCS11,
            package.pkcs11.name,
            PRODUCT_DIRECTORY,
        ),
    ] {
        insert(
            database,
            remove_file_sql,
            &[
                Value::Text(key),
                Value::Text(component),
                Value::Text(&long_file_name(name)),
                Value::Text(directory),
                Value::Integer(schema::REMOVE_FILE_ON_INSTALL),
            ],
        )?;
    }
    for removal in &removals {
        insert(
            database,
            remove_file_sql,
            &[
                Value::Text(&removal.key),
                Value::Text(COMPONENT_FILE),
                Value::Text(removal.name.as_deref().unwrap_or_default()),
                Value::Text(&removal.directory),
                Value::Integer(schema::REMOVE_FILE_ON_INSTALL | schema::REMOVE_FILE_ON_REMOVE),
            ],
        )?;
    }
    for (index, key) in package.strays.machine_keys.iter().enumerate() {
        let identifier = format!("{REMOVE_REGISTRY_PREFIX}{index}");
        insert(
            database,
            "INSERT INTO `RemoveRegistry` \
                (`RemoveRegistry`,`Root`,`Key`,`Name`,`Component_`) VALUES (?,?,?,?,?)",
            &[
                Value::Text(&identifier),
                Value::Integer(schema::REGISTRY_ROOT_LOCAL_MACHINE),
                Value::Text(key),
                Value::Text(schema::REGISTRY_WHOLE_KEY),
                Value::Text(COMPONENT_REGISTRY),
            ],
        )?;
    }
    Ok(())
}

/// Writes the custom actions, their rollback actions, and their sequence
/// rows.
fn write_custom_actions(database: &Database, package: &Package<'_>) -> Result<(), BuildError> {
    // Type 18 launches an installed executable. Never use NoImpersonate:
    // the watcher belongs to the interactive user, not the installer service.
    insert(
        database,
        "INSERT INTO `CustomAction` (`Action`,`Type`,`Source`,`Target`) VALUES (?,?,?,?)",
        &[
            Value::Text(schema::HANDOFF),
            Value::Integer(schema::ASYNC_INSTALLED_EXE),
            Value::Text(package.agent.key),
            Value::Text("--after-upgrade"),
        ],
    )?;
    for row in custom_action_rows(package.custom_actions) {
        insert(
            database,
            "INSERT INTO `CustomAction` (`Action`,`Type`,`Source`,`Target`) VALUES (?,?,?,?)",
            &[
                Value::Text(&row.action),
                Value::Integer(row.kind),
                Value::Text(package.file.key),
                Value::Text(row.entry_point),
            ],
        )?;
        insert(
            database,
            "INSERT INTO `InstallExecuteSequence` (`Action`,`Condition`,`Sequence`) VALUES (?,?,?)",
            &[
                Value::Text(&row.action),
                Value::Text(row.condition),
                Value::Integer(row.sequence),
            ],
        )?;
    }
    Ok(())
}

/// One row of the `Upgrade` table: a range of related product versions and
/// the property that receives the product codes found in it.
struct UpgradeRow<'a> {
    version_min: &'a str,
    version_max: &'a str,
    attributes: i32,
    action_property: &'static str,
}

/// The removing row and the detect-only row for a package at `version`.
///
/// The removing row reaches up to and including the package's own
/// `ProductVersion`: builds within one version slot share a `ProductVersion`
/// under distinct product codes, and the later install replaces the earlier
/// one. `FindRelatedProducts` runs only on the first install of a product
/// code, so a package never removes itself; ICE61 warns that the maximum is
/// not below the product version. The detect-only row starts strictly above
/// the version, so a downgrade is found but nothing is removed.
const UPGRADE_RULES: usize = 2; // Remove older packages and detect newer ones.

const fn upgrade_rows(version: &str) -> [UpgradeRow<'_>; UPGRADE_RULES] {
    [
        UpgradeRow {
            version_min: LOWEST_VERSION,
            version_max: version,
            attributes: schema::UPGRADE_VERSION_MIN_INCLUSIVE
                | schema::UPGRADE_VERSION_MAX_INCLUSIVE,
            action_property: OLDER_VERSION,
        },
        UpgradeRow {
            version_min: version,
            version_max: "",
            attributes: schema::UPGRADE_ONLY_DETECT,
            action_property: NEWER_VERSION,
        },
    ]
}

/// Writes major-upgrade detection and the downgrade guard.
fn write_upgrade_rules(
    database: &Database,
    package: &Package<'_>,
    upgrade_code: &str,
    version: &str,
) -> Result<(), BuildError> {
    let upgrade_sql = "INSERT INTO `Upgrade` \
        (`UpgradeCode`,`VersionMin`,`VersionMax`,`Language`,`Attributes`,`Remove`,`ActionProperty`) \
        VALUES (?,?,?,?,?,?,?)";
    for row in upgrade_rows(version) {
        insert(
            database,
            upgrade_sql,
            &[
                Value::Text(upgrade_code),
                Value::Text(row.version_min),
                Value::Text(row.version_max),
                Value::Text(""),
                Value::Integer(row.attributes),
                Value::Text(""),
                Value::Text(row.action_property),
            ],
        )?;
    }

    let downgrade_message = format!(
        "A newer version of {} is already installed.",
        package.product_name
    );
    let downgrade_condition = format!("NOT {NEWER_VERSION}");
    insert(
        database,
        "INSERT INTO `LaunchCondition` (`Condition`,`Description`) VALUES (?,?)",
        &[
            Value::Text(&downgrade_condition),
            Value::Text(&downgrade_message),
        ],
    )?;
    Ok(())
}

/// Writes the standard action sequences.
fn write_sequences(database: &Database) -> Result<(), BuildError> {
    sequence_rows(
        database,
        "InstallExecuteSequence",
        schema::INSTALL_EXECUTE_SEQUENCE,
    )?;
    sequence_rows(database, "InstallUISequence", schema::INSTALL_UI_SEQUENCE)?;
    sequence_rows(
        database,
        "AdminExecuteSequence",
        schema::ADMIN_EXECUTE_SEQUENCE,
    )?;
    sequence_rows(
        database,
        "AdvtExecuteSequence",
        schema::ADVT_EXECUTE_SEQUENCE,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        COMMON_APP_DATA_DIRECTORY, CustomAction, CustomActionRow, FIRST_INSTALL_CONDITION,
        INSTALL_CONDITION, LOWEST_VERSION, MINUTES_PER_DAY, NEWER_VERSION, OLDER_VERSION,
        REMOVE_FILE_PREFIX, ROLLBACK_PREFIX, RegistryData, RemoveFileRow, SECURE_CUSTOM_PROPERTIES,
        STRAY_FOLDER_PREFIX, Schedule, StrayFolder, UNINSTALL_CONDITION, Version,
        custom_action_rows, encode_registry, long_file_name, short_name, stray_rows, upgrade_rows,
    };
    use crate::schema;

    /// The package's actions as authored: one install action with its undo
    /// and one uninstall action.
    const ACTIONS: &[CustomAction<'static>] = &[
        CustomAction {
            name: "Register",
            entry_point: "DoRegister",
            schedule: Schedule::Install {
                rollback_entry_point: "UndoRegister",
            },
        },
        CustomAction {
            name: "Unregister",
            entry_point: "DoUnregister",
            schedule: Schedule::Uninstall,
        },
    ];

    #[test]
    fn an_install_action_is_preceded_by_its_rollback_action() {
        const AFTER_ROLLBACK: i32 = 2;
        let rows = custom_action_rows(ACTIONS);
        assert_eq!(
            rows,
            [
                CustomActionRow {
                    action: format!("{ROLLBACK_PREFIX}Register"),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_ROLLBACK,
                    entry_point: "UndoRegister",
                    condition: FIRST_INSTALL_CONDITION,
                    sequence: schema::INSTALL_ACTION_SEQUENCE + 1,
                },
                CustomActionRow {
                    action: "Register".to_owned(),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                    entry_point: "DoRegister",
                    condition: INSTALL_CONDITION,
                    sequence: schema::INSTALL_ACTION_SEQUENCE + AFTER_ROLLBACK,
                },
                CustomActionRow {
                    action: "Unregister".to_owned(),
                    kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                    entry_point: "DoUnregister",
                    condition: UNINSTALL_CONDITION,
                    sequence: schema::UNINSTALL_ACTION_SEQUENCE + 1,
                },
            ]
        );
    }

    #[test]
    fn an_install_action_without_undo_records_no_rollback() {
        let actions = [CustomAction {
            name: "Clean",
            entry_point: "DoClean",
            schedule: Schedule::InstallWithoutUndo,
        }];
        assert_eq!(
            custom_action_rows(&actions),
            [CustomActionRow {
                action: "Clean".to_owned(),
                kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                entry_point: "DoClean",
                condition: INSTALL_CONDITION,
                sequence: schema::INSTALL_ACTION_SEQUENCE + 1,
            }]
        );
    }

    #[test]
    fn a_first_install_action_runs_on_a_new_product_code_only_and_records_no_rollback() {
        let actions = [CustomAction {
            name: "Clean",
            entry_point: "DoClean",
            schedule: Schedule::FirstInstall,
        }];
        assert_eq!(
            custom_action_rows(&actions),
            [CustomActionRow {
                action: "Clean".to_owned(),
                kind: schema::CUSTOM_ACTION_INSTALLED_DLL_DEFERRED,
                entry_point: "DoClean",
                condition: FIRST_INSTALL_CONDITION,
                sequence: schema::INSTALL_ACTION_SEQUENCE + 1,
            }]
        );
    }

    #[test]
    fn every_schedule_gets_a_sequence_of_its_own() {
        let actions = [
            CustomAction {
                name: "Register",
                entry_point: "DoRegister",
                schedule: Schedule::Install {
                    rollback_entry_point: "UndoRegister",
                },
            },
            CustomAction {
                name: "Unregister",
                entry_point: "DoUnregister",
                schedule: Schedule::Uninstall,
            },
            CustomAction {
                name: "RemoveRoots",
                entry_point: "DoRemoveRoots",
                schedule: Schedule::InstallWithoutUndo,
            },
            CustomAction {
                name: "RemoveRootsOnUninstall",
                entry_point: "DoRemoveRoots",
                schedule: Schedule::Uninstall,
            },
            CustomAction {
                name: "RemoveEarlier",
                entry_point: "DoRemoveEarlier",
                schedule: Schedule::FirstInstall,
            },
        ];
        let rows = custom_action_rows(&actions);
        let mut sequences: Vec<i32> = rows.iter().map(|row| row.sequence).collect();
        sequences.sort_unstable();
        sequences.dedup();
        assert_eq!(sequences.len(), rows.len());
        let sequence_of = |name: &str| {
            rows.iter()
                .find(|row| row.action == name)
                .map(|row| row.sequence)
                .expect("row")
        };
        assert!(sequence_of("Register") < sequence_of("RemoveRoots"));
        assert!(sequence_of("RemoveRoots") < sequence_of("RemoveEarlier"));
        assert!(sequence_of("Unregister") < sequence_of("RemoveRootsOnUninstall"));
    }

    #[test]
    fn install_actions_run_between_the_files_and_the_registry_values() {
        let position = |action: &str| {
            schema::INSTALL_EXECUTE_SEQUENCE
                .iter()
                .find(|(name, _, _)| *name == action)
                .map(|(_, _, sequence)| *sequence)
                .expect("sequenced")
        };
        assert!(position("InstallFiles") < schema::INSTALL_ACTION_SEQUENCE);
        assert!(schema::INSTALL_ACTION_SEQUENCE < position("WriteRegistryValues"));
        assert!(position("RemoveFiles") < position("InstallFiles"));
        assert!(position("RemoveRegistryValues") < position("WriteRegistryValues"));
    }

    #[test]
    fn related_products_are_found_before_the_launch_conditions_read_them() {
        for sequence in [
            schema::INSTALL_EXECUTE_SEQUENCE,
            schema::INSTALL_UI_SEQUENCE,
        ] {
            let position = |action: &str| {
                sequence
                    .iter()
                    .find(|(name, _, _)| *name == action)
                    .map(|(_, _, order)| *order)
                    .expect("sequenced")
            };
            assert!(position("FindRelatedProducts") < position("LaunchConditions"));
        }
    }

    #[test]
    fn the_secured_properties_are_the_upgrade_action_properties() {
        let secured: Vec<&str> = SECURE_CUSTOM_PROPERTIES.split(';').collect();
        assert_eq!(secured, [OLDER_VERSION, NEWER_VERSION]);
    }

    #[test]
    fn a_stray_file_goes_before_its_folders_and_a_folder_before_its_parent() {
        let (folders, removals) = stray_rows(&["RefineID\\backup\\refineid_minidriver.dll"]);
        assert_eq!(
            folders,
            [
                StrayFolder {
                    directory: format!("{STRAY_FOLDER_PREFIX}0"),
                    parent: COMMON_APP_DATA_DIRECTORY.to_owned(),
                    name: "RefineID".to_owned(),
                },
                StrayFolder {
                    directory: format!("{STRAY_FOLDER_PREFIX}1"),
                    parent: format!("{STRAY_FOLDER_PREFIX}0"),
                    name: "backup".to_owned(),
                },
            ]
        );
        assert_eq!(
            removals,
            [
                RemoveFileRow {
                    key: format!("{REMOVE_FILE_PREFIX}0"),
                    name: Some("REFINEID.DLL|refineid_minidriver.dll".to_owned()),
                    directory: format!("{STRAY_FOLDER_PREFIX}1"),
                },
                RemoveFileRow {
                    key: format!("{REMOVE_FILE_PREFIX}1"),
                    name: None,
                    directory: format!("{STRAY_FOLDER_PREFIX}1"),
                },
                RemoveFileRow {
                    key: format!("{REMOVE_FILE_PREFIX}2"),
                    name: None,
                    directory: format!("{STRAY_FOLDER_PREFIX}0"),
                },
            ]
        );
    }

    #[test]
    fn stray_files_in_one_folder_share_its_directory_row() {
        let files = ["RefineID\\a.txt", "RefineID\\b.txt"];
        let (folders, removals) = stray_rows(&files);
        assert_eq!(folders.len(), 1);
        assert_eq!(removals.len(), files.len() + folders.len());
        assert!(
            removals
                .iter()
                .take(files.len())
                .all(|row| row.directory == folders[0].directory)
        );
    }

    #[test]
    fn a_name_that_fits_eight_three_is_written_alone() {
        assert_eq!(long_file_name("RefineID"), "RefineID");
        assert_eq!(long_file_name("backup"), "backup");
        assert_eq!(
            long_file_name("refineid_minidriver.dll"),
            "REFINEID.DLL|refineid_minidriver.dll"
        );
    }

    #[test]
    fn the_rollback_action_is_the_deferred_call_with_the_rollback_flag() {
        let deferred_call = schema::CUSTOM_ACTION_TYPE_DLL
            | schema::CUSTOM_ACTION_TYPE_SOURCE_FILE
            | schema::CUSTOM_ACTION_TYPE_IN_SCRIPT
            | schema::CUSTOM_ACTION_TYPE_NO_IMPERSONATE;
        let rows = custom_action_rows(ACTIONS);
        let rollback = &rows[0];
        let deferred = &rows[1];
        assert_eq!(deferred.kind, deferred_call);
        assert_eq!(
            rollback.kind,
            deferred_call | schema::CUSTOM_ACTION_TYPE_ROLLBACK
        );
        assert!(rollback.sequence < deferred.sequence);
    }

    #[test]
    fn action_names_stay_unique_across_the_rows() {
        let rows = custom_action_rows(ACTIONS);
        let mut names: Vec<&str> = rows.iter().map(|row| row.action.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), rows.len());
    }

    #[test]
    fn binary_registry_data_uses_the_hexadecimal_prefix() {
        const REGISTRY_BYTES: &[u8] = &[0x3b, 0x7f, 0x00, 0xff];
        let encoded = encode_registry(RegistryData::Binary(REGISTRY_BYTES));
        assert_eq!(encoded, "#x3b7f00ff");
    }

    #[test]
    fn text_registry_data_is_stored_verbatim() {
        let encoded = encode_registry(RegistryData::Text("refineid_minidriver.dll"));
        assert_eq!(encoded, "refineid_minidriver.dll");
    }

    #[test]
    fn empty_binary_data_still_carries_the_prefix() {
        assert_eq!(encode_registry(RegistryData::Binary(&[])), "#x");
    }

    #[test]
    fn parses_the_canonical_four_component_form() {
        const SAMPLE_DATE: (u8, u8, u8) = (26, 8, 7);
        const SAMPLE_TIME: u16 = 1533;
        let version = Version::parse("26.8.7.1533").expect("parses");
        assert_eq!(version.stamp().date(), SAMPLE_DATE);
        assert_eq!(version.stamp().time_of_day(), SAMPLE_TIME);
        assert_eq!(version.to_string(), "26.8.7.1533");
        assert_eq!(
            Version::parse("26.8.7.0905").expect("parses").to_string(),
            "26.8.7.905"
        );
        assert_eq!(
            Version::parse("26.8.7.905").expect("parses").to_string(),
            "26.8.7.905"
        );
        assert_eq!(
            Version::parse("26.8.7.5").expect("parses").to_string(),
            "26.8.7.5"
        );
    }

    #[test]
    fn rejects_out_of_range_components() {
        for text in [
            "26.8.7",      // three components
            "26.13.7.0",   // month
            "26.8.32.0",   // day
            "26.8.7.2400", // hour
            "26.8.7.1260", // minute
            "26.8.7.0.1",  // five components
            "twentysix.8.7.0",
        ] {
            assert!(Version::parse(text).is_err(), "{text} must be rejected");
        }
    }

    #[test]
    fn the_projection_folds_the_day_and_the_slot_of_the_day() {
        const FIRST_SLOT: u16 = 18_000;
        // 19:44 is minute 1184 of the day, slot 822 of 1000.
        let version = Version::parse("26.10.18.1944").expect("parses");
        assert_eq!(version.product_version().to_string(), "26.10.18822");
        let midnight = Version::parse("26.10.18.0").expect("parses");
        assert_eq!(midnight.product_version().build, FIRST_SLOT);
    }

    #[test]
    fn file_versions_preserve_minutes_in_the_same_product_slot() {
        let first = Version::parse("26.12.26.0").expect("midnight");
        let next = Version::parse("26.12.26.1").expect("one minute later");
        assert_eq!(first.product_version(), next.product_version());
        assert!(first < next);
        assert_ne!(first.to_string(), next.to_string());
    }

    #[test]
    fn the_projection_stays_inside_the_installer_limit() {
        const LAST_SLOT: u16 = 31_999;
        // The largest value the fold can produce: day 31 at 23:59, slot
        // 999. Windows Installer caps the build field at 65535.
        let latest = Version::parse("99.12.31.2359").expect("parses");
        assert_eq!(latest.product_version().build, LAST_SLOT);
    }

    #[test]
    fn the_projection_preserves_ordering() {
        let ordered = [
            "26.8.7.0",
            "26.8.7.2",
            "26.8.7.4",
            "26.8.7.1533",
            "26.8.7.2359",
            "26.8.8.0",
            "26.8.31.2359",
            "26.9.1.0",
            "26.12.31.2359",
            "27.1.1.0",
        ];
        let projected: Vec<_> = ordered
            .iter()
            .map(|text| Version::parse(text).expect("parses").product_version())
            .collect();
        for (earlier, later) in projected.iter().zip(projected.iter().skip(1)) {
            assert!(earlier < later, "{earlier:?} must precede {later:?}");
        }
    }

    #[test]
    fn builds_two_minutes_apart_get_distinct_versions() {
        const HHMM_PLACE: u32 = 100;
        const DISTINCT_MINUTES: u32 = 2;
        // A slot is 1.44 minutes: two minutes always cross a slot boundary,
        // while adjacent minutes may share one.
        let at = |minute: u32| {
            Version::parse(&format!(
                "26.8.7.{}",
                (minute / super::MINUTES_PER_HOUR) * HHMM_PLACE + minute % super::MINUTES_PER_HOUR
            ))
            .expect("parses")
            .product_version()
        };
        for minute in 0..MINUTES_PER_DAY {
            if minute + 1 < MINUTES_PER_DAY {
                assert!(at(minute) <= at(minute + 1), "minute {minute} is ordered");
            }
            if minute + DISTINCT_MINUTES < MINUTES_PER_DAY {
                assert!(
                    at(minute) < at(minute + DISTINCT_MINUTES),
                    "minute {minute} is two apart"
                );
            }
        }
        assert_eq!(at(0), at(1), "adjacent minutes may share a slot");
    }

    #[test]
    fn the_removing_row_includes_the_package_version() {
        let version = "26.10.18822";
        let [removing, detecting] = upgrade_rows(version);
        assert_eq!(removing.version_min, LOWEST_VERSION);
        assert_eq!(removing.version_max, version);
        assert_eq!(
            removing.attributes,
            schema::UPGRADE_VERSION_MIN_INCLUSIVE | schema::UPGRADE_VERSION_MAX_INCLUSIVE
        );
        assert_eq!(removing.action_property, OLDER_VERSION);
        assert_eq!(detecting.version_min, version);
        assert_eq!(detecting.version_max, "");
        assert_eq!(detecting.attributes, schema::UPGRADE_ONLY_DETECT);
        assert_eq!(detecting.action_property, NEWER_VERSION);
    }

    #[test]
    fn short_names_fit_the_eight_three_limit() {
        assert_eq!(short_name("refineid_minidriver.dll"), "REFINEID.DLL");
        assert_eq!(short_name("a.b"), "A.B");
        assert_eq!(short_name("noextension"), "NOEXTENS");
    }
}
