//! Tests for Windows Scheduled Task definitions.
//!
//! The first document is Microsoft's "Logon Trigger Example (XML)"; the second
//! is hand-built after the schema, in the UTF-16 form the files under
//! `System32\Tasks` take.

use hexcraft::events::{EventKind, EventSource};
use hexcraft::report;
use hexcraft::schtask::{ScheduledTask, TaskError, is_task_xml};

const LOGON_TRIGGER_EXAMPLE: &str = r#"<?xml version="1.0" ?>
<!--
This sample schedules a task to start notepad.exe when a user logs on.
-->
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo>
        <Date>2005-10-11T13:21:17-08:00</Date>
        <Author>AuthorName</Author>
        <Version>1.0.0</Version>
        <Description>Starts Notepad when a specified user logs on.</Description>
    </RegistrationInfo>
    <Triggers>
        <LogonTrigger>
            <StartBoundary>2005-10-11T13:21:17-08:00</StartBoundary>
            <EndBoundary>2006-01-01T00:00:00-08:00</EndBoundary>
            <Enabled>true</Enabled>
            <UserId>DOMAIN_NAME\UserName</UserId>
        </LogonTrigger>
    </Triggers>
    <Principals>
        <Principal>
            <GroupId>Builtin\Administrators</GroupId>
        </Principal>
    </Principals>
    <Settings>
        <Enabled>true</Enabled>
        <AllowStartOnDemand>true</AllowStartOnDemand>
        <AllowHardTerminate>true</AllowHardTerminate>
    </Settings>
    <Actions>
        <Exec>
            <Command>notepad.exe</Command>
        </Exec>
    </Actions>
</Task>
"#;

const PERSISTENCE: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2024-01-02T03:04:05.1234567</Date>
    <URI>\Updater</URI>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>false</Enabled></BootTrigger>
    <CalendarTrigger>
      <StartBoundary>2024-01-03T00:00:00Z</StartBoundary>
      <Repetition><Interval>PT5M</Interval></Repetition>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
    <EventTrigger>
      <Subscription>&lt;QueryList&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings><Hidden>true</Hidden><Enabled>false</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\System32\cmd.exe</Command>
      <Arguments>/c "a.bat &amp;&amp; b.bat"</Arguments>
      <WorkingDirectory>C:\Temp</WorkingDirectory>
    </Exec>
    <ComHandler>
      <ClassId>{11111111-2222-3333-4444-555555555555}</ClassId>
      <Data><![CDATA[<x/>]]></Data>
    </ComHandler>
  </Actions>
</Task>
"#;

fn utf16(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

#[test]
fn reads_microsofts_logon_trigger_example() {
    let task = ScheduledTask::parse(LOGON_TRIGGER_EXAMPLE.as_bytes()).unwrap();
    assert_eq!(task.author.as_deref(), Some("AuthorName"));
    assert_eq!(
        task.registered.as_deref(),
        Some("2005-10-11T13:21:17-08:00")
    );
    // 2005-10-11T21:21:17Z.
    assert_eq!(task.registered_unix(), Some(1_129_065_677));
    assert!(task.enabled && !task.hidden);
    assert_eq!(task.triggers.len(), 1);
    assert_eq!(task.triggers[0].kind, "LogonTrigger");
    assert!(task.triggers[0].enabled);
    assert_eq!(
        task.triggers[0].settings,
        [
            ("StartBoundary", "2005-10-11T13:21:17-08:00"),
            ("EndBoundary", "2006-01-01T00:00:00-08:00"),
            ("UserId", r"DOMAIN_NAME\UserName"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
    );
    assert_eq!(
        task.principals[0],
        [("GroupId".to_string(), r"Builtin\Administrators".to_string())]
    );
    assert_eq!(task.actions.len(), 1);
    assert_eq!(task.actions[0].kind, "Exec");
    assert_eq!(task.commands(), ["notepad.exe"]);
}

#[test]
fn reads_a_utf16_task_with_entities_and_several_actions() {
    let task = ScheduledTask::parse(&utf16(PERSISTENCE)).unwrap();
    assert_eq!(task.uri.as_deref(), Some(r"\Updater"));
    // No zone: read as UTC.
    assert_eq!(task.registered_unix(), Some(1_704_164_645));
    assert!(!task.enabled && task.hidden);
    let kinds: Vec<&str> = task.triggers.iter().map(|t| t.kind.as_str()).collect();
    assert_eq!(kinds, ["BootTrigger", "CalendarTrigger", "EventTrigger"]);
    assert!(!task.triggers[0].enabled && task.triggers[1].enabled);
    assert!(
        task.triggers[1]
            .settings
            .contains(&("Repetition/Interval".to_string(), "PT5M".to_string()))
    );
    assert_eq!(
        task.triggers[2].settings,
        [(
            "Subscription".to_string(),
            "<QueryList></QueryList>".to_string()
        )]
    );
    assert_eq!(
        task.commands(),
        [
            r#"C:\Windows\System32\cmd.exe /c "a.bat && b.bat""#,
            "COM {11111111-2222-3333-4444-555555555555}",
        ]
    );
}

#[test]
fn a_task_shows_in_the_description_and_the_timeline() {
    let bytes = utf16(PERSISTENCE);
    let description = report::describe(&bytes).unwrap().unwrap();
    assert_eq!(description.kind, "Scheduled task");
    for line in [
        r"URI: \Updater",
        "Hidden: yes",
        "Enabled: no",
        "UserId=S-1-5-18, RunLevel=HighestAvailable",
        r"WorkingDirectory=C:\Temp",
        "CalendarTrigger: StartBoundary=2024-01-03T00:00:00Z",
    ] {
        assert!(
            description.text.contains(line),
            "{line}\n{}",
            description.text
        );
    }

    let events = hexcraft::app::collect_document_events(&bytes);
    let [event] = events.events() else {
        panic!("{:?}", events.events());
    };
    assert_eq!(event.timestamp, 1_704_164_645);
    assert_eq!(event.source, EventSource::Other);
    assert_eq!(event.kind, EventKind::Created);
    assert_eq!(event.subject, r"\Updater");
    assert!(event.detail.contains("cmd.exe"), "{}", event.detail);
}

#[test]
fn other_and_damaged_documents_are_refused() {
    assert!(!is_task_xml(b"<?xml version=\"1.0\"?><plist></plist>"));
    assert!(!is_task_xml(b""));
    assert!(is_task_xml(LOGON_TRIGGER_EXAMPLE.as_bytes()));
    assert!(matches!(
        ScheduledTask::parse(b"<other/>"),
        Err(TaskError::NotATask)
    ));
    assert!(matches!(
        ScheduledTask::parse(b"<Task><Actions><Exec>"),
        Err(TaskError::Xml(_))
    ));
    // Truncation anywhere and deep nesting are errors, not panics.
    let bytes = utf16(PERSISTENCE);
    for length in 0..bytes.len() {
        let _ = ScheduledTask::parse(&bytes[..length]);
    }
    let deep = format!(
        "<Task>{}{}</Task>",
        "<a>".repeat(100_000),
        "</a>".repeat(100_000)
    );
    assert!(matches!(
        ScheduledTask::parse(deep.as_bytes()),
        Err(TaskError::Xml(_))
    ));
}

#[test]
fn hostile_sizes_are_refused() {
    let task = |body: &str| {
        format!(
            "<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">{body}</Task>"
        )
    };
    // Every value carries the names above it, so both are bounded.
    let many = task(&format!("<Actions>{}</Actions>", "<x/>".repeat(20_000)));
    assert!(matches!(
        ScheduledTask::parse(many.as_bytes()),
        Err(TaskError::Xml(_))
    ));
    let long = task(&format!("<{0}></{0}>", "n".repeat(1000)));
    assert!(matches!(
        ScheduledTask::parse(long.as_bytes()),
        Err(TaskError::Xml(_))
    ));
}
