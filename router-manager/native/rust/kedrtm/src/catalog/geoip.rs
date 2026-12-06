use serde_json::{Value, json};

const SOURCE: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip";

const COUNTRIES: &str = "ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz \
ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr \
ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp \
ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms \
mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw \
sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us \
uy uz va vc ve vg vi vn vu wf ws xk ye yt za zm zw";

pub(crate) fn countries() -> impl Iterator<Item = &'static str> {
    COUNTRIES.split_ascii_whitespace()
}

pub(crate) fn country(id: &str) -> Option<&str> {
    id.strip_prefix("geoip_")
        .filter(|code| countries().any(|known| known == *code))
}

pub(crate) fn descriptor(code: &str) -> Value {
    json!({
        "id":format!("geoip_{code}"),"label":format!("GeoIP / {}",code.to_ascii_uppercase()),
        "collection":"GeoIP","url":format!("{SOURCE}/{code}.srs"),
        "format":"binary","fakeip":false,"distribution_hidden":true
    })
}

pub(crate) fn blocked(row: &Value) -> bool {
    row["method"] == "direct"
        && row["kill_switch"] == true
        && row["failover"].as_array().is_some_and(Vec::is_empty)
}

pub(crate) fn valid_source(source: &Value) -> bool {
    source["rules"].as_array().is_some_and(|rules| {
        !rules.is_empty()
            && rules.iter().all(|rule| {
                rule.as_object().is_some_and(|row| {
                    row.keys()
                        .all(|key| matches!(key.as_str(), "ip_cidr" | "type" | "invert"))
                        && row.get("type").is_none_or(|value| value == "default")
                        && row.get("invert").is_none_or(|value| value == false)
                        && rule["ip_cidr"].as_array().is_some_and(|ranges| {
                            !ranges.is_empty()
                                && ranges.iter().all(|range| {
                                    range.as_str().is_some_and(|range| !range.ends_with("/0"))
                                })
                        })
                })
            })
    }) && crate::routing::validate_source(source).is_ok()
}
