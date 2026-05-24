"""
MALAWI SECMON v4 — Threat Detection Platform Backend
NewsAPI + OpenWeatherMap + PositionStack + Claude AI
"""

from fastapi import FastAPI, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import httpx
import asyncio
import re
import os
import json
import math
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from typing import Optional
import hashlib

app = FastAPI(title="Malawi SECMON v4 — Threat Detection Platform", version="4.0")

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ── API KEYS ──────────────────────────────────────────────────────────────────
NEWSAPI_KEY       = os.getenv("NEWSAPI_KEY", "")
OPENWEATHER_KEY   = os.getenv("OPENWEATHER_KEY", "")
POSITIONSTACK_KEY = os.getenv("POSITIONSTACK_KEY", "")
ANTHROPIC_KEY     = os.getenv("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL   = "claude-sonnet-4-20250514"

# ── CACHE ─────────────────────────────────────────────────────────────────────
_cache: dict[str, tuple[float, any]] = {}

def cache_get(key: str, ttl: int = 600):
    if key in _cache:
        ts, data = _cache[key]
        if datetime.utcnow().timestamp() - ts < ttl:
            return data
    return None

def cache_set(key: str, data):
    _cache[key] = (datetime.utcnow().timestamp(), data)

# ── DISTRICT DATABASE ─────────────────────────────────────────────────────────
DISTRICTS = {
    "lilongwe":       {"lat": -13.9626, "lng": 33.7741, "region": "Central",  "pop": 1080000},
    "blantyre":       {"lat": -15.7861, "lng": 35.0058, "region": "Southern", "pop": 900000},
    "zomba":          {"lat": -15.3833, "lng": 35.3167, "region": "Southern", "pop": 195000},
    "mzuzu":          {"lat": -11.4659, "lng": 34.0207, "region": "Northern", "pop": 220000},
    "kasungu":        {"lat": -13.0333, "lng": 33.4833, "region": "Central",  "pop": 180000},
    "dedza":          {"lat": -14.3667, "lng": 34.3333, "region": "Central",  "pop": 170000},
    "dowa":           {"lat": -13.6547, "lng": 33.9375, "region": "Central",  "pop": 160000},
    "ntcheu":         {"lat": -14.8167, "lng": 34.6333, "region": "Central",  "pop": 140000},
    "salima":         {"lat": -13.7833, "lng": 34.4333, "region": "Central",  "pop": 130000},
    "nkhotakota":     {"lat": -12.9237, "lng": 34.2960, "region": "Central",  "pop": 120000},
    "mchinji":        {"lat": -13.8000, "lng": 32.9000, "region": "Central",  "pop": 110000},
    "ntchisi":        {"lat": -13.3000, "lng": 33.6333, "region": "Central",  "pop": 90000},
    "mzimba":         {"lat": -11.9000, "lng": 33.6000, "region": "Northern", "pop": 200000},
    "rumphi":         {"lat": -11.0167, "lng": 33.8667, "region": "Northern", "pop": 110000},
    "karonga":        {"lat":  -9.9333, "lng": 33.9333, "region": "Northern", "pop": 90000},
    "chitipa":        {"lat":  -9.7017, "lng": 33.2686, "region": "Northern", "pop": 70000},
    "nkhata bay":     {"lat": -11.6000, "lng": 34.3000, "region": "Northern", "pop": 80000},
    "balaka":         {"lat": -14.9833, "lng": 34.9667, "region": "Southern", "pop": 160000},
    "machinga":       {"lat": -14.9667, "lng": 35.5167, "region": "Southern", "pop": 180000},
    "mangochi":       {"lat": -14.4789, "lng": 35.2636, "region": "Southern", "pop": 200000},
    "mulanje":        {"lat": -16.0333, "lng": 35.5000, "region": "Southern", "pop": 200000},
    "phalombe":       {"lat": -15.8000, "lng": 35.6500, "region": "Southern", "pop": 110000},
    "thyolo":         {"lat": -16.0667, "lng": 35.1333, "region": "Southern", "pop": 170000},
    "chiradzulu":     {"lat": -15.6667, "lng": 35.1500, "region": "Southern", "pop": 140000},
    "chikwawa":       {"lat": -16.0333, "lng": 34.8000, "region": "Southern", "pop": 180000},
    "nsanje":         {"lat": -16.9167, "lng": 35.2667, "region": "Southern", "pop": 110000},
    "mwanza":         {"lat": -15.6167, "lng": 34.5167, "region": "Southern", "pop": 80000},
    "neno":           {"lat": -15.3833, "lng": 34.6667, "region": "Southern", "pop": 70000},
    "limbe":          {"lat": -15.8333, "lng": 35.0500, "region": "Southern", "pop": 200000},
    "monkey bay":     {"lat": -14.0833, "lng": 34.9167, "region": "Southern", "pop": 20000},
    "area 25":        {"lat": -14.0100, "lng": 33.8000, "region": "Central",  "pop": 200000},
    "msundwe":        {"lat": -13.9500, "lng": 33.5000, "region": "Central",  "pop": 30000},
}
_SORTED_DISTRICTS = sorted(DISTRICTS.keys(), key=len, reverse=True)

# ── KEYWORDS ──────────────────────────────────────────────────────────────────
SECURITY_RE = re.compile(
    r'\b(murder|killed|kill|dead|bodies|body|robbery|robbed|theft|stolen|arrested|assault|'
    r'attack|violence|shot|stabbed|rape|kidnap|abduct|missing|armed|gun|weapon|machete|'
    r'arson|fire|bomb|explosion|flood|cyclone|storm|disaster|protest|riot|unrest|gang|'
    r'criminal|police|court|sentenced|corrupt|fraud|warrant|outbreak|epidemic|witchcraft|'
    r'mob|trafficking|smuggling|crackdown|hijack|burglary|drought|famine|cholera)\b',
    re.IGNORECASE
)

SEVERITY_WEIGHTS = {
    "murder":8,"killed":8,"dead":7,"bodies":7,"bomb":10,"explosion":10,
    "rape":9,"kidnap":9,"arson":7,"shot":7,"stabbed":7,"robbery":6,
    "armed":6,"gun":5,"assault":5,"attack":5,"violence":5,"arrested":4,
    "flood":7,"cyclone":9,"cholera":7,"outbreak":7,"epidemic":8,"famine":8,
    "protest":4,"riot":6,"corrupt":4,"fraud":4,"trafficking":6,"witchcraft":5,
    "drought":5,"theft":3,"stolen":3,"missing":4,"crackdown":4,
}

INCIDENT_TYPES = {
    "armed_robbery":    re.compile(r'\b(robbery|robbed|armed rob|gunpoint|hijack|carjack)\b', re.I),
    "murder":           re.compile(r'\b(murder|killed|kill|dead|bodies|homicide)\b', re.I),
    "assault":          re.compile(r'\b(assault|attack|beat|stab|slash|machete)\b', re.I),
    "sexual_violence":  re.compile(r'\b(rape|raped|sexual|molest|defile)\b', re.I),
    "kidnapping":       re.compile(r'\b(kidnap|abduct|missing person|trafficking)\b', re.I),
    "mob_justice":      re.compile(r'\b(mob|vigilante|lynched|burnt alive)\b', re.I),
    "civil_unrest":     re.compile(r'\b(protest|riot|unrest|demonstration|strike)\b', re.I),
    "political":        re.compile(r'\b(political|election|campaign|MCP|UTM|DPP|PP)\b', re.I),
    "corruption":       re.compile(r'\b(corrupt|bribe|fraud|embezzle|ACB)\b', re.I),
    "flood":            re.compile(r'\b(flood|flooding|inundat|overflow)\b', re.I),
    "disease_outbreak": re.compile(r'\b(cholera|outbreak|epidemic|disease|typhoid)\b', re.I),
    "disaster":         re.compile(r'\b(cyclone|storm|drought|famine|mudslide|lightning)\b', re.I),
    "wildlife":         re.compile(r'\b(crocodile|hippo|elephant|human wildlife)\b', re.I),
    "drug_crime":       re.compile(r'\b(drugs|narcotics|cannabis|trafficking|smuggling)\b', re.I),
    "witchcraft":       re.compile(r'\b(witchcraft|wizard|witch|albino|ritualist)\b', re.I),
    "property_crime":   re.compile(r'\b(theft|stolen|burglary|arson)\b', re.I),
}

def geocode_text(text: str) -> dict:
    t = text.lower()
    for name in _SORTED_DISTRICTS:
        if name in t:
            d = DISTRICTS[name]
            return {"district": name.title(), "lat": d["lat"], "lng": d["lng"], "region": d["region"]}
    return {"district": "Lilongwe", "lat": -13.9626, "lng": 33.7741, "region": "Central"}

def severity_score(text: str) -> tuple[str, int]:
    t = text.lower()
    score = sum(w for kw, w in SEVERITY_WEIGHTS.items() if kw in t)
    if re.search(r'\b(bomb|explosion|cyclone|state of emergency)\b', t, re.I): score = max(score, 80)
    label = "critical" if score>=20 else "high" if score>=10 else "elevated" if score>=5 else "low"
    return label, score

def guess_category(text: str) -> str:
    t = text.lower()
    if re.search(r'flood|drought|cyclone|rain|disaster|storm|cholera|outbreak|epidemic|disease|famine|mudslide', t): return "disaster"
    if re.search(r'murder|killed|robbery|arrested|assault|attack|shot|stabbed|rape|kidnap|armed|gun|arson|explosion|crime|suspect|court|witchcraft|trafficking', t): return "crime"
    if re.search(r'election|protest|parliament|government|minister|president|political|party|vote|mcp|utm|dpp|acb|corruption|warrant', t): return "political"
    return "general"

def guess_type(text: str) -> str:
    for itype, pat in INCIDENT_TYPES.items():
        if pat.search(text): return itype
    return "general_security"

def stable_id(title: str, source: str) -> str:
    return hashlib.md5(f"{title[:60]}{source}".encode()).hexdigest()[:10]

def deduplicate(items: list) -> list:
    seen, out = set(), []
    for a in items:
        key = re.sub(r'\W+', '', a.get("title","").lower())[:60]
        if key not in seen:
            seen.add(key)
            out.append(a)
    return out

# ── NEWSAPI FETCHER ────────────────────────────────────────────────────────────
async def fetch_newsapi(client: httpx.AsyncClient, query: str, page_size: int = 30) -> list:
    if not NEWSAPI_KEY:
        return []
    try:
        r = await client.get(
            "https://newsapi.org/v2/everything",
            params={
                "q": query,
                "language": "en",
                "sortBy": "publishedAt",
                "pageSize": page_size,
                "apiKey": NEWSAPI_KEY,
            },
            timeout=12,
        )
        data = r.json()
        articles = []
        for item in data.get("articles", []):
            title = (item.get("title") or "").strip()
            if not title or title == "[Removed]": continue
            desc = re.sub(r'<[^>]+>', '', item.get("description") or "")[:400].strip()
            combined = f"{title} {desc}"
            geo  = geocode_text(combined)
            sev, score = severity_score(combined)
            articles.append({
                "id":            stable_id(title, item.get("source",{}).get("name","")),
                "title":         title,
                "source":        item.get("source",{}).get("name","NewsAPI"),
                "link":          item.get("url","#"),
                "published":     item.get("publishedAt",""),
                "description":   desc,
                "category":      guess_category(combined),
                "severity":      sev,
                "severity_score":score,
                "district":      geo["district"],
                "region":        geo["region"],
                "lat":           geo["lat"],
                "lng":           geo["lng"],
                "incident_type": guess_type(combined),
            })
        return articles
    except Exception as e:
        print(f"NewsAPI error: {e}")
        return []

# ── RSS FALLBACK ───────────────────────────────────────────────────────────────
ALL_FEEDS = [
    ("NYASA TIMES",    "https://www.nyasatimes.com/feed/"),
    ("NATION ONLINE",  "https://mwnation.com/feed/"),
    ("MALAWI 24",      "https://malawi24.com/feed/"),
    ("MARAVI POST",    "https://www.maravipost.com/feed/"),
    ("FACE OF MALAWI", "https://www.faceofmalawi.com/feed/"),
    ("TIMES MW",       "https://times.mw/feed/"),
    ("ZODIAK ONLINE",  "https://www.zodiakmalawi.com/feed"),
    ("MARAVI EXPRESS", "https://maraviexpress.com/feed/"),
]

async def fetch_rss_fallback(client: httpx.AsyncClient, source: str, url: str, limit=15) -> list:
    try:
        r = await client.get(
            f"https://api.rss2json.com/v1/api.json?rss_url={url}&count={limit}", timeout=10
        )
        d = r.json()
        if d.get("status") == "ok" and d.get("items"):
            out = []
            for item in d["items"]:
                title = (item.get("title") or "").strip()
                if not title: continue
                desc = re.sub(r'<[^>]+>', '', item.get("description",""))[:400].strip()
                combined = f"{title} {desc}"
                geo = geocode_text(combined)
                sev, score = severity_score(combined)
                out.append({
                    "id": stable_id(title, source),
                    "title": title, "source": source,
                    "link": item.get("link","#"),
                    "published": item.get("pubDate", datetime.utcnow().isoformat()),
                    "description": desc,
                    "category": guess_category(combined),
                    "severity": sev, "severity_score": score,
                    "district": geo["district"], "region": geo["region"],
                    "lat": geo["lat"], "lng": geo["lng"],
                    "incident_type": guess_type(combined),
                })
            return out
    except Exception:
        pass
    return []

# ── OPENWEATHERMAP ─────────────────────────────────────────────────────────────
async def fetch_weather_for_district(client: httpx.AsyncClient, name: str, lat: float, lng: float) -> dict:
    if not OPENWEATHER_KEY:
        return {}
    try:
        r = await client.get(
            "https://api.openweathermap.org/data/2.5/weather",
            params={"lat": lat, "lon": lng, "appid": OPENWEATHER_KEY, "units": "metric"},
            timeout=8,
        )
        d = r.json()
        weather_id = d.get("weather",[{}])[0].get("id", 800)
        main  = d.get("main", {})
        wind  = d.get("wind", {})
        rain  = d.get("rain", {})
        # Compute weather threat contribution
        wthreat = 0
        wthreat += min(20, rain.get("1h", 0) * 2)         # heavy rain
        wthreat += 15 if weather_id < 300 else 0           # thunderstorm
        wthreat += 20 if weather_id < 232 else 0           # extreme thunder
        wthreat += 10 if weather_id in range(500,510) else 0  # rain
        wthreat += 25 if weather_id in range(900,910) else 0  # extreme
        wthreat += 5  if wind.get("speed",0) > 10 else 0
        return {
            "district": name,
            "temp_c":   round(main.get("temp", 0), 1),
            "feels_like": round(main.get("feels_like", 0), 1),
            "humidity": main.get("humidity", 0),
            "description": d.get("weather",[{}])[0].get("description","").title(),
            "wind_ms":  round(wind.get("speed", 0), 1),
            "rain_1h":  rain.get("1h", 0),
            "weather_id": weather_id,
            "weather_threat": min(100, wthreat),
            "icon": d.get("weather",[{}])[0].get("icon",""),
        }
    except Exception:
        return {}

async def fetch_all_weather() -> dict[str, dict]:
    cached = cache_get("weather", ttl=900)
    if cached: return cached
    key_districts = [
        ("lilongwe", -13.9626, 33.7741),
        ("blantyre",  -15.7861, 35.0058),
        ("mzuzu",     -11.4659, 34.0207),
        ("zomba",     -15.3833, 35.3167),
        ("nsanje",    -16.9167, 35.2667),
        ("salima",    -13.7833, 34.4333),
        ("karonga",    -9.9333, 33.9333),
        ("mangochi",  -14.4789, 35.2636),
        ("kasungu",   -13.0333, 33.4833),
        ("chikwawa",  -16.0333, 34.8000),
    ]
    async with httpx.AsyncClient() as client:
        tasks = [fetch_weather_for_district(client, n, la, lo) for n, la, lo in key_districts]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    weather = {r["district"]: r for r in results if isinstance(r, dict) and r}
    cache_set("weather", weather)
    return weather

# ── POSITIONSTACK GEOCODING ────────────────────────────────────────────────────
async def geocode_positionstack(location: str) -> dict | None:
    if not POSITIONSTACK_KEY:
        return None
    cached = cache_get(f"geo:{location}", ttl=86400)
    if cached: return cached
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                "http://api.positionstack.com/v1/forward",
                params={
                    "access_key": POSITIONSTACK_KEY,
                    "query": f"{location}, Malawi",
                    "limit": 1,
                    "country": "MW",
                },
                timeout=8,
            )
            data = r.json()
            if data.get("data"):
                item = data["data"][0]
                result = {
                    "lat":      item.get("latitude"),
                    "lng":      item.get("longitude"),
                    "label":    item.get("label",""),
                    "district": item.get("county") or item.get("locality") or location,
                }
                cache_set(f"geo:{location}", result)
                return result
    except Exception:
        pass
    return None

# ── THREAT ANALYSIS ENGINE ─────────────────────────────────────────────────────
def compute_district_risk(articles: list, weather: dict) -> dict:
    districts: dict[str, dict] = defaultdict(lambda: {
        "raw_score":0,"incident_count":0,"types":Counter(),
        "recent_score":0,"older_score":0,"region":"Unknown","pop":0,
    })
    now = datetime.utcnow()
    for a in articles:
        d = a.get("district","Lilongwe").lower()
        score = a.get("severity_score", 0)
        info  = DISTRICTS.get(d, DISTRICTS["lilongwe"])
        districts[d]["raw_score"]      += score
        districts[d]["incident_count"] += 1
        districts[d]["types"][a.get("incident_type","general")] += 1
        districts[d]["region"] = info["region"]
        districts[d]["pop"]    = info["pop"]
        try:
            pub = datetime.fromisoformat(a.get("published","")[:19])
            age_h = (now - pub).total_seconds() / 3600
        except: age_h = 48
        if age_h <= 24: districts[d]["recent_score"] += score
        else:           districts[d]["older_score"]  += score

    max_score = max((v["raw_score"] for v in districts.values()), default=1)
    result = {}
    for name, v in districts.items():
        risk_index = min(100, round(v["raw_score"] / max_score * 100))
        # Add weather threat contribution
        wdata = weather.get(name, {})
        w_boost = wdata.get("weather_threat", 0) // 5
        risk_index = min(100, risk_index + w_boost)
        dominant = v["types"].most_common(1)[0][0] if v["types"] else "unknown"
        r, o = v["recent_score"], v["older_score"] / 2 if v["older_score"] else 0
        trend = "rising" if r > o*1.25 else "falling" if r < o*0.75 else "stable"
        info  = DISTRICTS.get(name, DISTRICTS["lilongwe"])
        result[name] = {
            "district": name.title(), "region": v["region"],
            "population": v["pop"], "risk_index": risk_index,
            "raw_score": v["raw_score"], "incident_count": v["incident_count"],
            "dominant_type": dominant, "trend": trend,
            "lat": info["lat"], "lng": info["lng"],
            "weather": wdata,
        }
    return result

def compute_national_stats(articles: list, district_risk: dict) -> dict:
    sev  = Counter(a.get("severity") for a in articles)
    cat  = Counter(a.get("category") for a in articles)
    types= Counter(a.get("incident_type") for a in articles)
    n    = len(articles) or 1
    crit = sev.get("critical",0); high = sev.get("high",0); elev = sev.get("elevated",0)
    prob = min(95, round((crit*15+high*8+elev*4)/n*10 + crit*4))
    level= "CRITICAL" if prob>=70 or crit>=5 else "HIGH" if prob>=45 or crit>=2 else "ELEVATED" if prob>=25 or high>=3 else "MODERATE"
    sorted_d = sorted(district_risk.items(), key=lambda x:x[1]["risk_index"], reverse=True)
    hotspot  = sorted_d[0][1] if sorted_d else {}
    regional_risk = {}
    for reg in ["Central","Northern","Southern"]:
        ds = [v for v in district_risk.values() if v["region"]==reg]
        if ds: regional_risk[reg] = round(sum(d["risk_index"] for d in ds)/len(ds))
    return {
        "total_incidents": n,
        "severity_breakdown": dict(sev),
        "category_breakdown": dict(cat),
        "top_incident_types": types.most_common(5),
        "threat_probability": prob,
        "overall_threat_level": level,
        "hotspot_district": hotspot,
        "regional_risk": regional_risk,
        "rising_districts": [v for v in district_risk.values() if v["trend"]=="rising" and v["risk_index"]>20],
        "source_count": len(set(a.get("source") for a in articles)),
    }

def detect_patterns(articles: list) -> list:
    patterns = []
    type_districts: dict[str,set] = defaultdict(set)
    for a in articles:
        if a.get("severity") in ("critical","high"):
            type_districts[a.get("incident_type","")].add(a.get("district",""))
    for itype, dists in type_districts.items():
        if len(dists) >= 3:
            patterns.append({
                "pattern_type":"geographic_spread",
                "description":f"{itype.replace('_',' ').title()} spanning {len(dists)} districts",
                "districts":list(dists), "severity":"high", "confidence":min(90,40+len(dists)*10),
            })
    now = datetime.utcnow()
    recent_crit = [a for a in articles if a.get("severity") in ("critical","high")
                   and _hours_ago(a.get("published",""), now) <= 24]
    if len(recent_crit) >= 5:
        patterns.append({
            "pattern_type":"temporal_acceleration",
            "description":f"{len(recent_crit)} high-severity events in last 24h — surge detected",
            "districts":list(set(a["district"] for a in recent_crit)),
            "severity":"critical","confidence":75,
        })
    disaster = [a for a in articles if a.get("category")=="disaster"]
    disease  = [a for a in articles if a.get("incident_type")=="disease_outbreak"]
    if disaster and disease:
        patterns.append({
            "pattern_type":"compound_disaster_health",
            "description":"Active disaster + disease outbreak co-occurring — cascading risk",
            "districts":list(set([a["district"] for a in disaster+disease])),
            "severity":"high","confidence":80,
        })
    return patterns

def _hours_ago(pub: str, now: datetime) -> float:
    try:
        return (now - datetime.fromisoformat(pub[:19])).total_seconds()/3600
    except: return 999

def build_prediction(articles: list, district_risk: dict, stats: dict) -> dict:
    now = datetime.utcnow()
    month = now.month
    rainy_season   = month in (11,12,1,2,3,4)
    harvest_season = month in (4,5,6)
    rising = sorted([v for v in district_risk.values() if v["trend"]=="rising"],
                    key=lambda x:x["risk_index"], reverse=True)[:3]
    preds = []
    if rising: preds.append(f"Continued escalation expected in {', '.join(d['district'] for d in rising[:2])}")
    if any(a.get("incident_type")=="flood" for a in articles) and rainy_season:
        preds.append("Flood risk remains elevated in Shire River basin districts")
    if any(a.get("incident_type")=="disease_outbreak" for a in articles):
        preds.append("Disease cluster may expand — contact tracing critical")
    if stats["category_breakdown"].get("political",0) >= 3:
        preds.append("Political tension may produce further demonstrations")
    if not preds: preds.append("No major escalation forecast; routine monitoring sufficient")
    return {
        "generated_at": now.isoformat()+"Z",
        "threat_probability_24h": stats["threat_probability"],
        "overall_level": stats["overall_threat_level"],
        "hotspot_district": stats.get("hotspot_district",{}).get("district","Unknown"),
        "rising_districts": [d["district"] for d in rising],
        "predictions_24h": preds,
        "outlook_72h": (
            "Situation likely to worsen without intervention in rising-trend districts. "
            if rising else "Situation stable; standard posture adequate. "
        ) + ("Rainy season amplifies disaster risk." if rainy_season else "")
          + (" Harvest period: elevated rural crime risk." if harvest_season else ""),
        "seasonal_factors": {
            "rainy_season": rainy_season, "harvest_season": harvest_season,
            "flood_elevated": any(a.get("incident_type")=="flood" for a in articles),
            "disease_risk": any(a.get("incident_type")=="disease_outbreak" for a in articles),
            "political_risk": stats["category_breakdown"].get("political",0) >= 3,
        },
        "patterns": detect_patterns(articles),
    }

# ── AI HELPER ──────────────────────────────────────────────────────────────────
async def ai_call(prompt: str, max_tokens: int = 1200) -> str:
    if not ANTHROPIC_KEY: return ""
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key":ANTHROPIC_KEY,"anthropic-version":"2023-06-01","content-type":"application/json"},
                json={"model":ANTHROPIC_MODEL,"max_tokens":max_tokens,
                      "messages":[{"role":"user","content":prompt}]},
            )
            return r.json().get("content",[{}])[0].get("text","")
    except Exception as e:
        return f"[AI error: {e}]"

def parse_json(raw: str) -> dict:
    try: return json.loads(raw.replace("```json","").replace("```","").strip())
    except: return {"raw_response": raw}

# ── CORE DATA PIPELINE ─────────────────────────────────────────────────────────
async def _get_security_articles() -> list:
    cached = cache_get("security_articles", ttl=600)
    if cached: return cached

    async with httpx.AsyncClient() as client:
        # NewsAPI queries (parallel)
        newsapi_tasks = [
            fetch_newsapi(client, "Malawi crime murder robbery attack police", 30),
            fetch_newsapi(client, "Malawi flood disaster outbreak epidemic Malawi", 20),
            fetch_newsapi(client, "Malawi protest corruption arrest political violence", 20),
            fetch_newsapi(client, "Malawi security threat incident emergency", 20),
        ]
        # RSS fallback (parallel)
        rss_tasks = [fetch_rss_fallback(client, src, url) for src, url in ALL_FEEDS]

        all_results = await asyncio.gather(*(newsapi_tasks + rss_tasks), return_exceptions=True)

    articles = []
    for r in all_results:
        if isinstance(r, list): articles.extend(r)

    # Filter to security-relevant only
    articles = [a for a in articles if SECURITY_RE.search(a["title"]+" "+a.get("description",""))
                or a["category"] in ("crime","disaster","political")]
    articles = deduplicate(articles)
    articles.sort(key=lambda x: x.get("published",""), reverse=True)
    cache_set("security_articles", articles)
    return articles

async def _get_all_articles() -> list:
    cached = cache_get("all_articles", ttl=600)
    if cached: return cached
    async with httpx.AsyncClient() as client:
        tasks = [
            fetch_newsapi(client, "Malawi news", 50),
        ] + [fetch_rss_fallback(client, src, url) for src, url in ALL_FEEDS]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    articles = []
    for r in results:
        if isinstance(r, list): articles.extend(r)
    articles = deduplicate(articles)
    articles.sort(key=lambda x: x.get("published",""), reverse=True)
    cache_set("all_articles", articles)
    return articles

# ── ENDPOINTS ──────────────────────────────────────────────────────────────────
@app.get("/")
def home():
    return {
        "api":"Malawi SECMON v4 — Threat Detection Platform","version":"4.0","status":"Running",
        "data_sources":{"news":"NewsAPI + 8 RSS feeds","weather":"OpenWeatherMap","geocoding":"PositionStack","ai":"Claude"},
        "endpoints":{
            "GET /news/all":              "All news",
            "GET /news/incidents":        "Structured threat incidents with GPS",
            "GET /news/security":         "Security-filtered news",
            "GET /weather":               "Live weather for key districts",
            "GET /analysis/district-risk":"Per-district risk + weather overlay",
            "GET /analysis/national":     "National threat stats",
            "GET /analysis/predict":      "AI + rule-based prediction",
            "POST /analysis/incident":    "AI response plan for single incident",
            "POST /analysis/full":        "Full national intelligence brief",
            "GET /geocode?q=":            "PositionStack geocode a location",
        }
    }

@app.get("/news/all")
async def all_news():
    arts = await _get_all_articles()
    return {"total":len(arts),"fetched_at":datetime.utcnow().isoformat()+"Z","articles":arts}

@app.get("/news/security")
async def security_news():
    arts = await _get_security_articles()
    return {"total":len(arts),"fetched_at":datetime.utcnow().isoformat()+"Z","articles":arts}

@app.get("/news/incidents")
async def incidents():
    arts = await _get_security_articles()
    out  = []
    for a in arts:
        out.append({
            "id": a.get("id", stable_id(a["title"],a["source"])),
            "title": a["title"][:140],
            "description": a.get("description","")[:500],
            "district": a.get("district","Lilongwe"),
            "region": a.get("region","Central"),
            "lat": a.get("lat",-13.9626),
            "lng": a.get("lng",33.7741),
            "date": a.get("published","")[:10],
            "published": a.get("published",""),
            "severity": a.get("severity","low"),
            "severity_score": a.get("severity_score",0),
            "source": a["source"],
            "url": a.get("link","#"),
            "category": a.get("category","general"),
            "incident_type": a.get("incident_type","general_security"),
            "verified": False,
        })
    return {"total":len(out),"fetched_at":datetime.utcnow().isoformat()+"Z","incidents":out}

@app.get("/weather")
async def weather():
    data = await fetch_all_weather()
    return {"fetched_at":datetime.utcnow().isoformat()+"Z","districts":data}

@app.get("/geocode")
async def geocode_endpoint(q: str = Query(...)):
    result = await geocode_positionstack(q)
    if result: return result
    geo = geocode_text(q)
    return geo

@app.get("/analysis/district-risk")
async def district_risk_endpoint():
    cached = cache_get("district_risk_v4", ttl=300)
    if cached: return cached
    arts    = await _get_security_articles()
    weather = await fetch_all_weather()
    risk    = compute_district_risk(arts, weather)
    sorted_risk = dict(sorted(risk.items(), key=lambda x:x[1]["risk_index"], reverse=True))
    result = {"generated_at":datetime.utcnow().isoformat()+"Z","district_count":len(risk),"districts":sorted_risk}
    cache_set("district_risk_v4", result)
    return result

@app.get("/analysis/national")
async def national_analysis():
    cached = cache_get("national_v4", ttl=300)
    if cached: return cached
    arts    = await _get_security_articles()
    weather = await fetch_all_weather()
    risk    = compute_district_risk(arts, weather)
    stats   = compute_national_stats(arts, risk)
    result  = {"generated_at":datetime.utcnow().isoformat()+"Z","stats":stats}
    cache_set("national_v4", result)
    return result

@app.get("/analysis/predict")
async def predict_endpoint():
    cached = cache_get("predict_v4", ttl=1800)
    if cached: return cached
    arts    = await _get_security_articles()
    weather = await fetch_all_weather()
    risk    = compute_district_risk(arts, weather)
    stats   = compute_national_stats(arts, risk)
    pred    = build_prediction(arts, risk, stats)
    ai_text = ""
    if ANTHROPIC_KEY and arts:
        top = arts[:8]
        summary = "\n".join([f"- [{a['severity'].upper()}] {a['title']} ({a['district']})" for a in top])
        dist_s  = ", ".join([f"{v['district']}({v['risk_index']})" for v in list(risk.values())[:5]])
        prompt  = f"""SECMON Malawi threat platform. Analyze current situation:
INCIDENTS: {len(arts)} total, {stats['severity_breakdown'].get('critical',0)} critical
TOP EVENTS:\n{summary}
HIGH-RISK DISTRICTS: {dist_s}
THREAT PROBABILITY: {stats['threat_probability']}%

Respond ONLY in JSON (no markdown):
{{"executive_summary":"3 sentences","primary_threat_vector":"single biggest threat","escalation_risk":"what could cause rapid escalation","recommended_posture":"NORMAL|HEIGHTENED|HIGH READINESS|EMERGENCY","top_interventions":["action1","action2","action3"],"confidence_assessment":"note on data quality"}}"""
        raw = await ai_call(prompt, 800)
        ai_text = parse_json(raw)
    result = {
        "generated_at": datetime.utcnow().isoformat()+"Z",
        "rule_based": pred, "statistics": stats,
        "ai_assessment": ai_text,
        "district_risk_top": dict(list(sorted(risk.items(), key=lambda x:x[1]["risk_index"],reverse=True))[:10]),
    }
    cache_set("predict_v4", result)
    return result

@app.post("/analysis/incident")
async def analyze_incident(incident: dict):
    if not ANTHROPIC_KEY:
        return JSONResponse(status_code=503, content={"error":"AI not configured"})
    prompt = f"""SECMON Malawi threat analyst. Generate response plan for:
INCIDENT: {incident.get('title','Unknown')}
DISTRICT: {incident.get('district','Unknown')} ({incident.get('region','')})
SEVERITY: {incident.get('severity','').upper()}
TYPE: {incident.get('incident_type','').replace('_',' ').title()}
DESCRIPTION: {incident.get('description','None')}
DATE: {incident.get('date','')}

Respond ONLY in JSON (no markdown):
{{"threat_assessment":"2-3 sentences","prediction_24h":"likely next 24h","prediction_72h":"72h outlook","risk_factors":["f1","f2","f3"],"immediate_actions":["a1","a2"],"short_term_actions":["a1","a2","a3"],"relief_plan":["r1","r2","r3"],"coordinating_agencies":["ag1","ag2","ag3"],"communications":"public comms approach","alert_level":"CRITICAL|HIGH|ELEVATED|MODERATE","confidence":75}}"""
    raw  = await ai_call(prompt, 1200)
    return {"incident":incident,"analysis":parse_json(raw),"generated_at":datetime.utcnow().isoformat()+"Z"}

@app.post("/analysis/full")
async def full_assessment():
    if not ANTHROPIC_KEY:
        return JSONResponse(status_code=503, content={"error":"AI not configured"})
    arts    = await _get_security_articles()
    weather = await fetch_all_weather()
    risk    = compute_district_risk(arts, weather)
    stats   = compute_national_stats(arts, risk)
    pred    = build_prediction(arts, risk, stats)
    pats    = detect_patterns(arts)
    top_crit = [a for a in arts if a["severity"]=="critical"][:6]
    top_dist = list(risk.items())[:6]
    prompt = f"""SECMON Malawi national intelligence brief.
SITUATION: {len(arts)} incidents, {stats['severity_breakdown'].get('critical',0)} critical, threat prob {stats['threat_probability']}%
TOP CRITICAL:\n{chr(10).join([f"  [{i+1}] {a['district']}: {a['title']}" for i,a in enumerate(top_crit)])}
TOP RISK DISTRICTS:\n{chr(10).join([f"  {v['district']}: risk {v['risk_index']}/100, {v['trend']}, {v['dominant_type']}" for k,v in top_dist])}
PATTERNS: {len(pats)} detected

Respond ONLY in JSON (no markdown):
{{"classification":"UNCLASSIFIED // FOR OFFICIAL USE","executive_summary":"4-5 sentences","primary_threats":[{{"threat":"name","assessment":"2 sentences","districts":["d1"],"trend":"rising|stable|falling"}}],"emerging_patterns":"cross-district pattern analysis","forecast_24h":"detailed 24h","forecast_72h":"72h outlook","national_response_priorities":[{{"priority":1,"action":"action","agency":"agency","timeline":"Immediate|24h|72h"}}],"resource_deployment":["r1","r2","r3"],"watch_areas":["a1","a2","a3"],"recommended_posture":"NORMAL|HEIGHTENED|HIGH READINESS|EMERGENCY","confidence_level":80,"data_gaps":"limitations"}}"""
    raw  = await ai_call(prompt, 2000)
    return {
        "generated_at": datetime.utcnow().isoformat()+"Z",
        "brief": parse_json(raw), "statistics": stats,
        "prediction": pred, "district_risk": dict(list(risk.items())[:15]),
        "patterns": pats, "weather_summary": weather,
    }

@app.get("/news/search")
async def search(q: str = Query(..., min_length=2)):
    arts = await _get_all_articles()
    ql   = q.lower()
    results = [a for a in arts if ql in a["title"].lower() or ql in a.get("description","").lower()]
    return {"search_term":q,"results_count":len(results),"articles":results}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
