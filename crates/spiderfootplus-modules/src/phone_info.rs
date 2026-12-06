//! What a phone number says about itself. The country comes from the
//! number's calling code, with no network at all. With the operator's own
//! numverify key the module also reports the carrier, the line type and the
//! location the number is registered in.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct PhoneInfo;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "phone_info",
        summary: "Country of a phone number from its calling code (offline); carrier, line type and location with your numverify key",
        categories: ["Real World"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["PHONE_NUMBER"],
        produced: ["COUNTRY_NAME", "PROVIDER_TELCO", "PHONE_NUMBER_TYPE", "GEOINFO", "RAW_RIR_DATA"],
        options: [
            ("api_key", "", "numverify (apilayer) API key; optional, the country needs none"),
            ("api_base", "http://apilayer.net", "numverify API base URL"),
            ("max_numbers", "50", "Stop after this many numbers")
        ],
        source: "numverify"
    }
});

/// ITU calling codes. A code is never a prefix of another, so the first
/// match of the 1, 2 or 3 leading digits is the answer. `+1` and `+7` are
/// shared plans and name their main members.
const CODES: &[(&str, &str)] = &[
    (
        "1",
        "United States or Canada (North American Numbering Plan)",
    ),
    ("7", "Russia or Kazakhstan"),
    ("20", "Egypt"),
    ("27", "South Africa"),
    ("30", "Greece"),
    ("31", "Netherlands"),
    ("32", "Belgium"),
    ("33", "France"),
    ("34", "Spain"),
    ("36", "Hungary"),
    ("39", "Italy"),
    ("40", "Romania"),
    ("41", "Switzerland"),
    ("43", "Austria"),
    ("44", "United Kingdom"),
    ("45", "Denmark"),
    ("46", "Sweden"),
    ("47", "Norway"),
    ("48", "Poland"),
    ("49", "Germany"),
    ("51", "Peru"),
    ("52", "Mexico"),
    ("53", "Cuba"),
    ("54", "Argentina"),
    ("55", "Brazil"),
    ("56", "Chile"),
    ("57", "Colombia"),
    ("58", "Venezuela"),
    ("60", "Malaysia"),
    ("61", "Australia"),
    ("62", "Indonesia"),
    ("63", "Philippines"),
    ("64", "New Zealand"),
    ("65", "Singapore"),
    ("66", "Thailand"),
    ("81", "Japan"),
    ("82", "South Korea"),
    ("84", "Vietnam"),
    ("86", "China"),
    ("90", "Turkey"),
    ("91", "India"),
    ("92", "Pakistan"),
    ("93", "Afghanistan"),
    ("94", "Sri Lanka"),
    ("95", "Myanmar"),
    ("98", "Iran"),
    ("211", "South Sudan"),
    ("212", "Morocco"),
    ("213", "Algeria"),
    ("216", "Tunisia"),
    ("218", "Libya"),
    ("220", "Gambia"),
    ("221", "Senegal"),
    ("222", "Mauritania"),
    ("223", "Mali"),
    ("224", "Guinea"),
    ("225", "Ivory Coast"),
    ("226", "Burkina Faso"),
    ("227", "Niger"),
    ("228", "Togo"),
    ("229", "Benin"),
    ("230", "Mauritius"),
    ("231", "Liberia"),
    ("232", "Sierra Leone"),
    ("233", "Ghana"),
    ("234", "Nigeria"),
    ("235", "Chad"),
    ("236", "Central African Republic"),
    ("237", "Cameroon"),
    ("238", "Cape Verde"),
    ("239", "Sao Tome and Principe"),
    ("240", "Equatorial Guinea"),
    ("241", "Gabon"),
    ("242", "Republic of the Congo"),
    ("243", "Democratic Republic of the Congo"),
    ("244", "Angola"),
    ("245", "Guinea-Bissau"),
    ("248", "Seychelles"),
    ("249", "Sudan"),
    ("250", "Rwanda"),
    ("251", "Ethiopia"),
    ("252", "Somalia"),
    ("253", "Djibouti"),
    ("254", "Kenya"),
    ("255", "Tanzania"),
    ("256", "Uganda"),
    ("257", "Burundi"),
    ("258", "Mozambique"),
    ("260", "Zambia"),
    ("261", "Madagascar"),
    ("262", "Reunion or Mayotte"),
    ("263", "Zimbabwe"),
    ("264", "Namibia"),
    ("265", "Malawi"),
    ("266", "Lesotho"),
    ("267", "Botswana"),
    ("268", "Eswatini"),
    ("269", "Comoros"),
    ("291", "Eritrea"),
    ("297", "Aruba"),
    ("298", "Faroe Islands"),
    ("299", "Greenland"),
    ("350", "Gibraltar"),
    ("351", "Portugal"),
    ("352", "Luxembourg"),
    ("353", "Ireland"),
    ("354", "Iceland"),
    ("355", "Albania"),
    ("356", "Malta"),
    ("357", "Cyprus"),
    ("358", "Finland"),
    ("359", "Bulgaria"),
    ("370", "Lithuania"),
    ("371", "Latvia"),
    ("372", "Estonia"),
    ("373", "Moldova"),
    ("374", "Armenia"),
    ("375", "Belarus"),
    ("376", "Andorra"),
    ("377", "Monaco"),
    ("378", "San Marino"),
    ("380", "Ukraine"),
    ("381", "Serbia"),
    ("382", "Montenegro"),
    ("383", "Kosovo"),
    ("385", "Croatia"),
    ("386", "Slovenia"),
    ("387", "Bosnia and Herzegovina"),
    ("389", "North Macedonia"),
    ("420", "Czech Republic"),
    ("421", "Slovakia"),
    ("423", "Liechtenstein"),
    ("501", "Belize"),
    ("502", "Guatemala"),
    ("503", "El Salvador"),
    ("504", "Honduras"),
    ("505", "Nicaragua"),
    ("506", "Costa Rica"),
    ("507", "Panama"),
    ("509", "Haiti"),
    ("591", "Bolivia"),
    ("592", "Guyana"),
    ("593", "Ecuador"),
    ("595", "Paraguay"),
    ("597", "Suriname"),
    ("598", "Uruguay"),
    ("670", "East Timor"),
    ("673", "Brunei"),
    ("675", "Papua New Guinea"),
    ("676", "Tonga"),
    ("679", "Fiji"),
    ("685", "Samoa"),
    ("852", "Hong Kong"),
    ("853", "Macau"),
    ("855", "Cambodia"),
    ("856", "Laos"),
    ("880", "Bangladesh"),
    ("886", "Taiwan"),
    ("960", "Maldives"),
    ("961", "Lebanon"),
    ("962", "Jordan"),
    ("963", "Syria"),
    ("964", "Iraq"),
    ("965", "Kuwait"),
    ("966", "Saudi Arabia"),
    ("967", "Yemen"),
    ("968", "Oman"),
    ("970", "Palestine"),
    ("971", "United Arab Emirates"),
    ("972", "Israel"),
    ("973", "Bahrain"),
    ("974", "Qatar"),
    ("975", "Bhutan"),
    ("976", "Mongolia"),
    ("977", "Nepal"),
    ("992", "Tajikistan"),
    ("993", "Turkmenistan"),
    ("994", "Azerbaijan"),
    ("995", "Georgia"),
    ("996", "Kyrgyzstan"),
    ("998", "Uzbekistan"),
];

/// The number as digits only, when it is written in international form.
pub fn digits(number: &str) -> Option<String> {
    let s = number.trim();
    let rest = s.strip_prefix('+')?;
    let d: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
    (6..=15).contains(&d.len()).then_some(d)
}

/// The country a number's calling code belongs to.
pub fn country(number: &str) -> Option<&'static str> {
    let d = digits(number)?;
    (1..=3).find_map(|n| {
        let prefix = d.get(..n)?;
        CODES
            .iter()
            .find(|(c, _)| *c == prefix)
            .map(|(_, name)| *name)
    })
}

#[async_trait]
impl Module for PhoneInfo {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(d) = digits(&event.data) else {
            return Ok(());
        };
        if !ctx.first_in_capped("number", d.as_str(), ctx.opt_usize("max_numbers", 50)) {
            return Ok(());
        }
        if let Some(c) = country(&event.data) {
            ctx.emit("COUNTRY_NAME", c, event).await;
        }
        let key = crate::keyed::key(ctx);
        if key.is_empty() {
            return Ok(());
        }
        let base = crate::keyed::base(ctx, "http://apilayer.net");
        let url = format!("{base}/api/validate?access_key={key}&number={d}");
        let r = ctx.http.get(&url).await.map_err(|e| {
            anyhow::anyhow!(crate::keyed::redact(
                &format!("numverify unreachable: {e:#}"),
                key
            ))
        })?;
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| anyhow::anyhow!("numverify gave an answer that is not JSON"))?;
        // numverify reports a refused key or a used-up quota with HTTP 200.
        if let Some(err) = v.get("error") {
            let info = err
                .get("info")
                .and_then(Value::as_str)
                .unwrap_or("request refused");
            anyhow::bail!("numverify: {}", crate::keyed::redact(info, key));
        }
        if v.get("valid").and_then(Value::as_bool) != Some(true) {
            return Ok(());
        }
        let text = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        if let Some(carrier) = text("carrier") {
            ctx.emit("PROVIDER_TELCO", carrier, event).await;
        }
        if let Some(line) = text("line_type") {
            ctx.emit("PHONE_NUMBER_TYPE", line, event).await;
        }
        let place: Vec<&str> = [text("location"), text("country_name")]
            .into_iter()
            .flatten()
            .collect();
        if !place.is_empty() {
            ctx.emit("GEOINFO", place.join(", "), event).await;
        }
        ctx.emit("RAW_RIR_DATA", r.body.clone(), event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_country() {
        assert_eq!(country("+442071838750"), Some("United Kingdom"));
        assert_eq!(country("+91 98765 43210"), Some("India"));
        assert_eq!(country("+35312345678"), Some("Ireland"));
        assert!(country("+14155550100")
            .unwrap()
            .starts_with("United States"));
        assert_eq!(country("4155550100"), None);
        assert_eq!(country("+999123456"), None);
    }

    #[test]
    fn no_code_is_a_prefix_of_another() {
        for (a, _) in CODES {
            for (b, _) in CODES {
                assert!(a == b || !b.starts_with(a), "{a} is a prefix of {b}");
            }
        }
    }
}
