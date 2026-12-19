use chrono::{DateTime, Datelike, Duration, LocalResult, Months, NaiveDate, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frequency {
    Daily,
    Weekly,
    Monthly,
}

impl Frequency {
    pub fn parse(text: &str) -> Option<Frequency> {
        match text.trim().to_ascii_lowercase().as_str() {
            "daily" | "day" => Some(Frequency::Daily),
            "weekly" | "week" => Some(Frequency::Weekly),
            "monthly" | "month" => Some(Frequency::Monthly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Frequency::Daily => "daily",
            Frequency::Weekly => "weekly",
            Frequency::Monthly => "monthly",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub frequency: Frequency,
    pub hour: u32,
    pub minute: u32,
    pub weekday: u32,
    pub day_of_month: u32,
    pub tz: Tz,
}

pub fn parse_tz(text: &str) -> Option<Tz> {
    let text = text.trim();
    if text.is_empty() {
        return Some(Tz::UTC);
    }
    text.parse::<Tz>().ok()
}

fn resolve(tz: Tz, naive: NaiveDateTime) -> Option<DateTime<Utc>> {
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(t) => Some(t.with_timezone(&Utc)),
        LocalResult::Ambiguous(first, _) => Some(first.with_timezone(&Utc)),
        LocalResult::None => {
            let mut probe = naive;
            for _ in 0..8 {
                probe += Duration::minutes(30);
                if let LocalResult::Single(t) | LocalResult::Ambiguous(t, _) = tz.from_local_datetime(&probe) {
                    return Some(t.with_timezone(&Utc));
                }
            }
            None
        }
    }
}

fn matches(rule: &Rule, date: NaiveDate) -> bool {
    match rule.frequency {
        Frequency::Daily => true,
        Frequency::Weekly => date.weekday().number_from_monday() == rule.weekday.clamp(1, 7),
        Frequency::Monthly => date.day() == rule.day_of_month.clamp(1, 28),
    }
}

pub fn next_run(rule: &Rule, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let start = after.with_timezone(&rule.tz).date_naive().pred_opt()?;
    let hour = rule.hour.min(23);
    let minute = rule.minute.min(59);
    (0..400)
        .filter_map(|offset| start.checked_add_signed(Duration::days(offset)))
        .filter(|date| matches(rule, *date))
        .filter_map(|date| date.and_hms_opt(hour, minute, 0).and_then(|naive| resolve(rule.tz, naive)))
        .find(|at| *at > after)
}

pub fn period_start(frequency: Frequency, end: DateTime<Utc>, tz: Tz) -> DateTime<Utc> {
    match frequency {
        Frequency::Daily => end - Duration::days(1),
        Frequency::Weekly => end - Duration::days(7),
        Frequency::Monthly => {
            let local = end.with_timezone(&tz).naive_local();
            local
                .checked_sub_months(Months::new(1))
                .and_then(|naive| resolve(tz, naive))
                .unwrap_or(end - Duration::days(30))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text).unwrap().with_timezone(&Utc)
    }

    fn rule(frequency: Frequency, hour: u32, minute: u32, weekday: u32, dom: u32, tz: &str) -> Rule {
        Rule { frequency, hour, minute, weekday, day_of_month: dom, tz: parse_tz(tz).unwrap() }
    }

    #[test]
    fn daily_runs_today_or_tomorrow() {
        let r = rule(Frequency::Daily, 8, 30, 1, 1, "UTC");
        assert_eq!(next_run(&r, utc("2026-05-10T07:00:00Z")).unwrap(), utc("2026-05-10T08:30:00Z"));
        assert_eq!(next_run(&r, utc("2026-05-10T08:30:00Z")).unwrap(), utc("2026-05-11T08:30:00Z"));
    }

    #[test]
    fn weekly_uses_local_weekday_and_timezone() {
        let r = rule(Frequency::Weekly, 9, 0, 1, 1, "Asia/Tokyo");
        assert_eq!(next_run(&r, utc("2026-12-18T00:00:00Z")).unwrap(), utc("2026-12-21T00:00:00Z"));
        let r = rule(Frequency::Weekly, 23, 30, 7, 1, "America/Los_Angeles");
        assert_eq!(next_run(&r, utc("2026-12-18T00:00:00Z")).unwrap(), utc("2026-12-21T07:30:00Z"));
    }

    #[test]
    fn monthly_handles_month_ends_and_year_rollover() {
        let r = rule(Frequency::Monthly, 6, 0, 1, 28, "UTC");
        assert_eq!(next_run(&r, utc("2027-02-28T06:00:00Z")).unwrap(), utc("2027-03-28T06:00:00Z"));
        let r = rule(Frequency::Monthly, 0, 0, 1, 1, "Europe/Berlin");
        assert_eq!(next_run(&r, utc("2026-12-18T00:00:00Z")).unwrap(), utc("2026-12-31T23:00:00Z"));
        let r = rule(Frequency::Monthly, 0, 0, 1, 40, "UTC");
        assert_eq!(next_run(&r, utc("2026-01-29T00:00:00Z")).unwrap(), utc("2026-02-28T00:00:00Z"));
    }

    #[test]
    fn dst_gap_moves_forward_and_overlap_picks_first() {
        let r = rule(Frequency::Daily, 2, 30, 1, 1, "America/New_York");
        assert_eq!(next_run(&r, utc("2026-03-08T00:00:00Z")).unwrap(), utc("2026-03-08T07:00:00Z"));
        let r = rule(Frequency::Daily, 1, 30, 1, 1, "America/New_York");
        assert_eq!(next_run(&r, utc("2026-11-01T04:00:00Z")).unwrap(), utc("2026-11-01T05:30:00Z"));
        assert_eq!(next_run(&r, utc("2026-11-01T05:30:00Z")).unwrap(), utc("2026-11-02T06:30:00Z"));
        let r = rule(Frequency::Daily, 9, 0, 1, 1, "Europe/London");
        assert_eq!(next_run(&r, utc("2026-03-28T10:00:00Z")).unwrap(), utc("2026-03-29T08:00:00Z"));
    }

    #[test]
    fn monthly_period_is_one_local_month() {
        let tz = parse_tz("UTC").unwrap();
        assert_eq!(period_start(Frequency::Monthly, utc("2026-03-31T06:00:00Z"), tz), utc("2026-02-28T06:00:00Z"));
        assert_eq!(period_start(Frequency::Weekly, utc("2026-03-31T06:00:00Z"), tz), utc("2026-03-24T06:00:00Z"));
        assert!(parse_tz("Mars/Olympus").is_none());
    }
}
