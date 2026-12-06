//! `xtask::column_vitality` — compare §9.1 observations with dated column rulings.
//! Depends-on: crates=[postgres, time]; services=[PostgreSQL(any) r=[ops.column_vitality]]; env=[HUMAUX_TEST_PG_DSN]; modules=[]
//! Called-by: [xtask::main]
//! Invariants: [latest observation per column; no_data is not a pass; only effective, explicit rulings cover a decorative column]
//! Spec: Baseline §9.1, §57.1, §80.1 (G80-7)

use std::collections::BTreeMap;

use postgres::{Client, NoTls, error::SqlState};
use time::{Date, Month, OffsetDateTime};

const SOURCE: &str = "ops.column_vitality";
const REGISTRY: &str = "docs/decisions/columns.md";
const HEADER: &str = "| 列 | 裁决 | 生效日（UTC） | 截止日（UTC） | 理由 |";
const RULING_TEXT: &str = include_str!("../../docs/decisions/columns.md");

struct Observation {
    table: String,
    column: String,
    total: i64,
    live: i64,
    verdict: String,
}

struct Ruling<'a> {
    action: &'a str,
    starts: Date,
    due: Date,
}

type Rulings<'a> = BTreeMap<&'a str, Ruling<'a>>;

fn date(input: &str) -> Option<Date> {
    if input.len() != 10 {
        return None;
    }
    let (year, tail) = input.split_once('-')?;
    let (month, day) = tail.split_once('-')?;
    let month = Month::try_from(month.parse::<u8>().ok()?).ok()?;
    let value = Date::from_calendar_date(year.parse().ok()?, month, day.parse().ok()?).ok()?;
    (value.to_string() == input).then_some(value)
}

fn identifier(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|c| c == b'_' || c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|c| c == b'_' || c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn qualified(value: &str, parts: usize) -> bool {
    value.split('.').count() == parts && value.split('.').all(identifier)
}

fn parse_rulings(text: &str) -> Result<Rulings<'_>, String> {
    let mut table = text
        .lines()
        .enumerate()
        .skip_while(|(_, line)| line.trim() != HEADER);
    if table.next().is_none()
        || table.next().map(|(_, line)| line.trim()) != Some("|---|---|---|---|---|")
    {
        return Err(format!("{REGISTRY}: missing ruling table or separator"));
    }

    let mut rulings = BTreeMap::new();
    for (index, line) in table.take_while(|(_, line)| !line.trim().is_empty()) {
        let location = format!("{REGISTRY}:{}", index + 1);
        let cells = line
            .trim()
            .strip_prefix('|')
            .and_then(|row| row.strip_suffix('|'));
        let fields: Vec<_> = cells
            .unwrap_or_default()
            .split('|')
            .map(str::trim)
            .collect();
        let &[key, action @ ("keep" | "DROP COLUMN"), starts, due, reason] = fields.as_slice()
        else {
            return Err(format!(
                "{location}: expected a column, keep or DROP COLUMN, two UTC dates, and a reason"
            ));
        };
        let (Some(starts), Some(due)) = (date(starts), date(due)) else {
            return Err(format!(
                "{location}: ruling dates must be valid YYYY-MM-DD dates"
            ));
        };
        if !qualified(key, 3) || starts > due || reason.is_empty() || matches!(reason, "-" | "—")
        {
            return Err(format!(
                "{location}: expected schema.table.column, a non-inverted validity period, and a reason"
            ));
        }
        if rulings
            .insert(
                key,
                Ruling {
                    action,
                    starts,
                    due,
                },
            )
            .is_some()
        {
            return Err(format!("{location}: duplicate ruling for {key}"));
        }
    }
    Ok(rulings)
}

fn read_observations(dsn: &str) -> Result<Vec<Observation>, postgres::Error> {
    // dep: PostgreSQL(any) — §9.1 admits observation from the disposable CI database.
    let mut client = Client::connect(dsn, NoTls)?;
    // dep: PostgreSQL(any) — §9.1 must not extend database write access.
    let mut tx = client.build_transaction().read_only(true).start()?;
    let rows = tx.query(
        "SELECT DISTINCT ON (table_name, column_name) table_name, column_name, total, live, verdict
         FROM ops.column_vitality
         ORDER BY table_name, column_name, window_start DESC",
        &[],
    )?;
    rows.into_iter()
        .map(|row| {
            Ok(Observation {
                table: row.try_get(0)?,
                column: row.try_get(1)?,
                total: row.try_get(2)?,
                live: row.try_get(3)?,
                verdict: row.try_get(4)?,
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Pass,
    Fail,
    NotApplicable,
}

struct Report {
    status: Status,
    details: Vec<String>,
}

impl Report {
    fn single(status: Status, detail: String) -> Self {
        Self {
            status,
            details: vec![detail],
        }
    }

    fn emit(self) -> i32 {
        let status = match self.status {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::NotApplicable => "not_applicable",
        };
        println!("column-vitality: {status} ({SOURCE})");
        for line in self.details {
            println!("  {line}");
        }
        i32::from(self.status == Status::Fail)
    }
}

fn judge(observations: &[Observation], rulings: &Rulings<'_>, today: Date) -> Report {
    let mut details = Vec::new();
    let mut assessed = 0;
    let mut failed = 0;
    for row in observations {
        let key = format!("{}.{}", row.table, row.column);
        if !qualified(&row.table, 2) || !identifier(&row.column) {
            failed += 1;
            details.push(format!(
                "{key:?}: invalid identity; record schema.table and column_name in {SOURCE}"
            ));
            continue;
        }
        let counts = format!("{key} (total={}, live={})", row.total, row.live);
        let issue = match (row.verdict.as_str(), row.total, row.live) {
            ("no_data", 0, 0) => {
                details.push(format!("{counts}: no_data"));
                continue;
            }
            ("pass", total, live) if live > 0 && live <= total => None,
            ("fail", total, 0) if total > 0 => match rulings.get(key.as_str()) {
                None => Some(format!(
                    "no ruling; register a dated keep or DROP COLUMN in {REGISTRY}"
                )),
                Some(ruling) if today < ruling.starts => Some(format!(
                    "ruling starts {}; review the effective date in {REGISTRY}",
                    ruling.starts
                )),
                Some(ruling) if today > ruling.due => Some(format!(
                    "ruling expired {}; review the cause or apply the approved migration; record the decision in {REGISTRY}",
                    ruling.due
                )),
                Some(ruling) => {
                    details.push(format!(
                        "{counts}: {} ruling valid through {} UTC ({REGISTRY})",
                        ruling.action, ruling.due
                    ));
                    None
                }
            },
            _ => Some(format!(
                "invalid verdict/counts; check the §9.1 probe recording to {SOURCE}"
            )),
        };
        assessed += 1;
        if let Some(reason) = issue {
            failed += 1;
            details.push(format!("{counts}: {reason}"));
        }
    }

    let status = if failed != 0 {
        Status::Fail
    } else if assessed == 0 {
        details.push(format!(
            "missing object: {SOURCE} has no observations with total > 0"
        ));
        Status::NotApplicable
    } else {
        Status::Pass
    };
    details.push(format!(
        "observations={}, assessed={assessed}, failed={failed}, as_of={today} UTC",
        observations.len()
    ));
    Report { status, details }
}

pub fn run(args: &[String]) -> i32 {
    if !args.is_empty() {
        eprintln!("usage: cargo xtask column-vitality");
        return 2;
    }
    let rulings = match parse_rulings(RULING_TEXT) {
        Ok(rulings) => rulings,
        Err(message) => return Report::single(Status::Fail, message).emit(),
    };
    let Some(dsn) = std::env::var("HUMAUX_TEST_PG_DSN")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return Report::single(
            Status::NotApplicable,
            format!(
                "missing object: {SOURCE} in the disposable CI PostgreSQL (HUMAUX_TEST_PG_DSN)"
            ),
        )
        .emit();
    };
    match read_observations(&dsn) {
        Ok(rows) => judge(&rows, &rulings, OffsetDateTime::now_utc().date()).emit(),
        Err(error) => {
            let report = match error.code() {
                Some(&SqlState::UNDEFINED_TABLE | &SqlState::INVALID_SCHEMA_NAME) => {
                    Report::single(
                        Status::NotApplicable,
                        format!(
                            "missing object: {SOURCE}; apply the migrations to the disposable CI PostgreSQL"
                        ),
                    )
                }
                code => Report::single(
                    Status::Fail,
                    format!(
                        "cannot read {SOURCE} in the disposable CI PostgreSQL (SQLSTATE {}); check the connection and SELECT access",
                        code.map_or("unavailable", SqlState::code)
                    ),
                ),
            };
            report.emit()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "private.synthetic_fixture.decorative";
    const KEEP: &str = "| private.synthetic_fixture.decorative | keep | 2026-12-01 | 2026-12-06 | Derived at fixture activation |";
    const EXPIRED: &str = "| private.synthetic_fixture.decorative | keep | 2026-12-01 | 2026-12-05 | Derived at fixture activation |";

    fn fixture(total: i64, live: i64, verdict: &str, rows: &str) -> Report {
        let registry = format!("{HEADER}\n|---|---|---|---|---|\n{rows}");
        let observation = Observation {
            table: "private.synthetic_fixture".into(),
            column: "decorative".into(),
            total,
            live,
            verdict: verdict.into(),
        };
        judge(
            &[observation],
            &parse_rulings(&registry).unwrap(),
            date("2026-12-06").unwrap(),
        )
    }

    fn asserted_report(report: Report, status: Status, reason: &str) {
        let details = report.details.join("\n");
        let observed = report.status;
        let code = report.emit();
        assert_eq!(observed, status, "{details}");
        assert_eq!(code, i32::from(status == Status::Fail));
        assert!(details.contains(reason), "{details}");
    }

    #[test]
    fn missing_ruling_reports_fail() {
        asserted_report(
            fixture(1, 0, "fail", ""),
            Status::Fail,
            &format!("no ruling; register a dated keep or DROP COLUMN in {REGISTRY}"),
        );
    }

    #[test]
    fn expired_ruling_reports_fail() {
        asserted_report(
            fixture(1, 0, "fail", EXPIRED),
            Status::Fail,
            "ruling expired 2026-12-05",
        );
    }

    #[test]
    fn non_default_observation_reports_pass() {
        asserted_report(
            fixture(1, 0, "fail", ""),
            Status::Pass,
            "assessed=1, failed=0",
        );
    }

    #[test]
    fn effective_ruling_reports_pass() {
        asserted_report(
            fixture(1, 0, "fail", EXPIRED),
            Status::Pass,
            "keep ruling valid through 2026-12-06 UTC",
        );
        let drop = KEEP.replace("| keep |", "| DROP COLUMN |");
        asserted_report(
            fixture(1, 0, "fail", &drop),
            Status::Pass,
            "DROP COLUMN ruling valid through",
        );
    }

    #[test]
    fn absent_or_empty_observation_is_not_applicable() {
        asserted_report(
            judge(
                &[],
                &parse_rulings(RULING_TEXT).unwrap(),
                date("2026-12-06").unwrap(),
            ),
            Status::NotApplicable,
            "missing object: ops.column_vitality",
        );
        asserted_report(
            fixture(0, 0, "no_data", ""),
            Status::NotApplicable,
            "(total=0, live=0): no_data",
        );
        asserted_report(
            fixture(1, 2, "pass", ""),
            Status::Fail,
            "invalid verdict/counts",
        );
    }

    #[test]
    fn future_duplicate_and_malformed_rulings_do_not_cover() {
        let future = KEEP.replace("2026-12-01 | 2026-12-06", "2026-12-07 | 2026-12-08");
        asserted_report(
            fixture(1, 0, "fail", &future),
            Status::Fail,
            "ruling starts 2026-12-07",
        );
        let registry = |rows: &str| format!("{HEADER}\n|---|---|---|---|---|\n{rows}");
        let duplicate = registry(&format!("{KEEP}\n{KEEP}"));
        assert!(
            parse_rulings(&duplicate)
                .err()
                .unwrap()
                .contains(&format!("duplicate ruling for {KEY}"))
        );
        let bad_date = registry(&KEEP.replace("2026-12-06", "2026-02-31"));
        assert!(
            parse_rulings(&bad_date)
                .err()
                .unwrap()
                .contains("valid YYYY-MM-DD dates")
        );
        let empty_reason = registry(&KEEP.replace("Derived at fixture activation", "—"));
        assert!(
            parse_rulings(&empty_reason)
                .err()
                .unwrap()
                .contains("and a reason")
        );
    }
}
