//! Picks a likely billing currency from an IANA time zone name.
//!
//! This is only a default: an explicit currency always wins, and the server falls back to the
//! tenant's currency when it has no exchange rate for the suggestion.

use crate::enterprise::pricing::Currency;
use std::path::Path;

/// Returns the currency used in `time_zone` (e.g. `Africa/Johannesburg` is ZAR), or `None` for
/// location-free zones such as `UTC` and places whose currency is not supported.
pub fn currency_for_time_zone(time_zone: &str) -> Option<Currency> {
    if let Some((region, _)) = time_zone.split_once('/') {
        match region {
            "Australia" => return Some(Currency::Aud),
            "Canada" => return Some(Currency::Cad),
            "US" => return Some(Currency::Usd),
            "Brazil" => return Some(Currency::Brl),
            "Mexico" => return Some(Currency::Mxn),
            _ => {}
        }
    }
    if [
        "America/Indiana/",
        "America/Kentucky/",
        "America/North_Dakota/",
    ]
    .iter()
    .any(|prefix| time_zone.starts_with(prefix))
    {
        return Some(Currency::Usd);
    }
    let currency = match time_zone {
        "Africa/Johannesburg" => Currency::Zar,
        "Africa/Ceuta" | "Asia/Famagusta" | "Asia/Nicosia" | "Atlantic/Azores"
        | "Atlantic/Canary" | "Atlantic/Madeira" | "Europe/Amsterdam" | "Europe/Andorra"
        | "Europe/Athens" | "Europe/Berlin" | "Europe/Bratislava" | "Europe/Brussels"
        | "Europe/Busingen" | "Europe/Dublin" | "Europe/Helsinki" | "Europe/Lisbon"
        | "Europe/Ljubljana" | "Europe/Luxembourg" | "Europe/Madrid" | "Europe/Malta"
        | "Europe/Mariehamn" | "Europe/Monaco" | "Europe/Nicosia" | "Europe/Paris"
        | "Europe/Podgorica" | "Europe/Riga" | "Europe/Rome" | "Europe/San_Marino"
        | "Europe/Sofia" | "Europe/Tallinn" | "Europe/Vatican" | "Europe/Vienna"
        | "Europe/Vilnius" | "Europe/Zagreb" => Currency::Eur,
        "Europe/London" | "Europe/Belfast" | "Europe/Guernsey" | "Europe/Isle_of_Man"
        | "Europe/Jersey" | "GB" => Currency::Gbp,
        "Europe/Zurich" | "Europe/Vaduz" => Currency::Chf,
        "Europe/Stockholm" => Currency::Sek,
        "Europe/Oslo" | "Arctic/Longyearbyen" => Currency::Nok,
        "Europe/Copenhagen" | "Atlantic/Faroe" | "America/Nuuk" | "America/Godthab" => {
            Currency::Dkk
        }
        "Europe/Warsaw" | "Poland" => Currency::Pln,
        "Asia/Tokyo" | "Japan" => Currency::Jpy,
        "Asia/Seoul" | "ROK" => Currency::Krw,
        "Asia/Kolkata" | "Asia/Calcutta" => Currency::Inr,
        "Asia/Singapore" | "Singapore" => Currency::Sgd,
        "Asia/Hong_Kong" | "Hongkong" => Currency::Hkd,
        "Pacific/Auckland" | "Pacific/Chatham" | "NZ" | "NZ-CHAT" => Currency::Nzd,
        "America/Adak"
        | "America/Anchorage"
        | "America/Boise"
        | "America/Chicago"
        | "America/Denver"
        | "America/Detroit"
        | "America/Indianapolis"
        | "America/Juneau"
        | "America/Los_Angeles"
        | "America/Louisville"
        | "America/Menominee"
        | "America/Metlakatla"
        | "America/New_York"
        | "America/Nome"
        | "America/Phoenix"
        | "America/Puerto_Rico"
        | "America/Sitka"
        | "America/St_Thomas"
        | "America/Yakutat"
        | "Pacific/Guam"
        | "Pacific/Honolulu"
        | "Pacific/Pago_Pago"
        | "Pacific/Saipan" => Currency::Usd,
        "America/Atikokan"
        | "America/Blanc-Sablon"
        | "America/Cambridge_Bay"
        | "America/Creston"
        | "America/Dawson"
        | "America/Dawson_Creek"
        | "America/Edmonton"
        | "America/Fort_Nelson"
        | "America/Glace_Bay"
        | "America/Goose_Bay"
        | "America/Halifax"
        | "America/Inuvik"
        | "America/Iqaluit"
        | "America/Moncton"
        | "America/Montreal"
        | "America/Rankin_Inlet"
        | "America/Regina"
        | "America/Resolute"
        | "America/St_Johns"
        | "America/Swift_Current"
        | "America/Toronto"
        | "America/Vancouver"
        | "America/Whitehorse"
        | "America/Winnipeg"
        | "America/Yellowknife" => Currency::Cad,
        "America/Bahia_Banderas"
        | "America/Cancun"
        | "America/Chihuahua"
        | "America/Ciudad_Juarez"
        | "America/Hermosillo"
        | "America/Matamoros"
        | "America/Mazatlan"
        | "America/Merida"
        | "America/Mexico_City"
        | "America/Monterrey"
        | "America/Ojinaga"
        | "America/Tijuana" => Currency::Mxn,
        "America/Araguaina"
        | "America/Bahia"
        | "America/Belem"
        | "America/Boa_Vista"
        | "America/Campo_Grande"
        | "America/Cuiaba"
        | "America/Fortaleza"
        | "America/Maceio"
        | "America/Manaus"
        | "America/Noronha"
        | "America/Porto_Velho"
        | "America/Recife"
        | "America/Rio_Branco"
        | "America/Santarem"
        | "America/Sao_Paulo" => Currency::Brl,
        _ => return None,
    };
    Some(currency)
}

/// The IANA name of this machine's time zone. `None` on Windows unless `TZ` is set: its native
/// zones span several currencies (the GUI still works there, since browsers report IANA names).
pub fn local_time_zone() -> Option<String> {
    if let Ok(tz) = std::env::var("TZ") {
        let tz = tz.trim().trim_start_matches(':');
        if !tz.is_empty() {
            return zone_name(tz);
        }
    }
    std::fs::read_link("/etc/localtime")
        .ok()
        .as_deref()
        .and_then(Path::to_str)
        .and_then(zone_name)
        .or_else(|| zone_name(std::fs::read_to_string("/etc/timezone").ok()?.trim()))
}

/// Accepts a bare zone name or a path into a zoneinfo database.
fn zone_name(raw: &str) -> Option<String> {
    let name = raw.rsplit_once("zoneinfo/").map_or(raw, |(_, name)| name);
    let name = name
        .strip_prefix("posix/")
        .or_else(|| name.strip_prefix("right/"))
        .unwrap_or(name);
    let plausible = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('/')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b));
    plausible.then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_zones_to_currencies() {
        for (zone, currency) in [
            ("Africa/Johannesburg", Some(Currency::Zar)),
            ("Europe/Berlin", Some(Currency::Eur)),
            ("Europe/London", Some(Currency::Gbp)),
            ("America/New_York", Some(Currency::Usd)),
            ("America/Indiana/Knox", Some(Currency::Usd)),
            ("America/Toronto", Some(Currency::Cad)),
            ("Australia/Sydney", Some(Currency::Aud)),
            ("Asia/Tokyo", Some(Currency::Jpy)),
            ("UTC", None),
            ("Etc/GMT-2", None),
            ("Africa/Nairobi", None),
        ] {
            assert_eq!(currency_for_time_zone(zone), currency, "{zone}");
        }
    }

    #[test]
    fn extracts_zone_names() {
        let zone = Some("Africa/Johannesburg".to_string());
        assert_eq!(zone_name("Africa/Johannesburg"), zone);
        assert_eq!(zone_name("/usr/share/zoneinfo/Africa/Johannesburg"), zone);
        assert_eq!(
            zone_name("/var/db/timezone/zoneinfo/Africa/Johannesburg"),
            zone
        );
        assert_eq!(
            zone_name("../usr/share/zoneinfo/posix/Africa/Johannesburg"),
            zone
        );
        assert_eq!(zone_name("/etc/custom"), None);
        assert_eq!(zone_name("bad zone\n"), None);
    }
}
