"""Local domain and IP intelligence for email risk scoring.

No paid API and no external service account. DNS uses dnspython (already a
project dependency); RDAP uses the stdlib urllib client against rdap.org, which
is the free successor to WHOIS.

Every failure path is NEUTRAL: an unavailable lookup adds zero risk and says so.
Missing data must never be read as evidence of a threat.
"""
import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen

logger = logging.getLogger(__name__)

DOMAIN_BOOST_CAP = 10
YOUNG_DOMAIN_DAYS = 30
RDAP_URL = 'https://rdap.org/domain/{domain}'
RDAP_TIMEOUT = 4
MX_TIMEOUT = 2
MAX_RDAP_BYTES = 65536
CACHE_TTL_SECONDS = 3600

_UTC = timezone.utc
_DOMAIN_RE = re.compile(
    r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$')
_ADDRESS_RE = re.compile(r'([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+)')
_AUTH_RE = re.compile(r'\b(spf|dkim|dmarc)\s*=\s*([a-z]+)', re.IGNORECASE)
_IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_IPV6_RE = re.compile(r'\b(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f:.]+\b')


def _header_items(headers):
    if isinstance(headers, dict):
        return list(headers.items())
    out = []
    for header in headers or []:
        if isinstance(header, dict):
            out.append((header.get('name', ''), header.get('value', '')))
        elif isinstance(header, (tuple, list)) and len(header) == 2:
            out.append((header[0], header[1]))
    return out


def _header_values(headers, name):
    wanted = name.lower()
    return [value for key, value in _header_items(headers)
            if str(key).lower() == wanted and isinstance(value, str)]


def extract_sender_domain(sender):
    """Domain of the real From: address. Display names are never trusted."""
    if not sender or not isinstance(sender, str):
        return ''
    match = _ADDRESS_RE.search(sender)
    if not match:
        return ''
    domain = match.group(2).strip('.-').lower()
    return domain if _DOMAIN_RE.match(domain) else ''


def _valid_ips(candidates):
    valid = []
    for candidate in candidates:
        candidate = candidate.strip('.,;')
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        text = str(ip)
        if text not in valid:
            valid.append(text)
    return valid


def extract_received_ips(headers):
    """ IPs from Received hops, deduped and capped at 10. Malformed hops ignored."""
    found = []
    for value in _header_values(headers, 'Received'):
        lower = value.lower()
        start = lower.find('from ')
        if start == -1:
            continue
        segment = value[start + 5:]
        end = re.search(r'\bby\b', segment, re.IGNORECASE)
        if end:
            segment = segment[:end.start()]
        bracket = re.search(r'\[([^\]]+)\]', segment)
        candidates = [bracket.group(1)] if bracket else []
        candidates += _IPV4_RE.findall(segment) + _IPV6_RE.findall(segment)
        for ip in _valid_ips(candidates):
            if ip not in found:
                found.append(ip)
            if len(found) == 10:
                return found
    return found


def check_auth_results(headers):
    """SPF/DKIM/DMARC from Authentication-Results. Missing or unknown = 'none'."""
    result = {'spf': 'none', 'dkim': 'none', 'dmarc': 'none'}
    for value in _header_values(headers, 'Authentication-Results'):
        for method, outcome in _AUTH_RE.findall(value):
            key = method.lower()
            if key not in result or result[key] != 'none':
                continue
            outcome = outcome.lower()
            result[key] = outcome if outcome in ('pass', 'fail') else 'none'
    return result


def check_mx(domain, resolver=None):
    """True = MX exists, False = NXDOMAIN, None = check unavailable."""
    if not domain:
        return None
    if resolver is None:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = MX_TIMEOUT
        resolver.lifetime = MX_TIMEOUT
    try:
        resolver.resolve(domain, 'MX')
        return True
    except LookupError:
        return False
    except Exception as exc:
        logger.debug('MX lookup unavailable for %s: %s', domain, exc)
        return None


def _rdap_fetch(domain):
    request = Request(RDAP_URL.format(domain=domain),
                      headers={'Accept': 'application/rdap+json',
                               'User-Agent': 'spam-protection-local/1.0'})
    with urlopen(request, timeout=RDAP_TIMEOUT) as response:
        raw = response.read(MAX_RDAP_BYTES + 1)
        if len(raw) > MAX_RDAP_BYTES:
            raise ValueError('RDAP response exceeds size limit')
        return json.loads(raw.decode('utf-8', 'replace'))


def domain_age_days(domain, fetch=None, now=None):
    """Registration age in whole days, or None when RDAP has no usable date."""
    if not domain:
        return None
    if fetch is None:
        fetch = _rdap_fetch
    try:
        data = fetch(domain) or {}
        for event in data.get('events') or []:
            if str(event.get('eventAction', '')).lower() != 'registration':
                continue
            raw = event.get('eventDate')
            if not raw:
                return None
            registered = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
            if registered.tzinfo is None:
                registered = registered.replace(tzinfo=_UTC)
            reference = now or datetime.now(_UTC)
            return max(0, (reference - registered).days)
    except Exception as exc:
        logger.debug('RDAP age unavailable for %s: %s', domain, exc)
    return None


def analyze_domain(sender, headers, cache=None, now=None, resolver=None,
                   fetch=None, network=True):
    """Build one bounded domain signal. Always returns a dict, never raises.

    Header checks are cheap. MX and RDAP are network calls, so callers can set
    network=False for a fast scan; missing values stay neutral.
    """
    reference = now or datetime.now(_UTC)
    domain = extract_sender_domain(sender)
    auth = check_auth_results(headers)
    received_ips = extract_received_ips(headers)
    mx = check_mx(domain, resolver=resolver) if (domain and network) else None

    age_days = None
    if domain and network and cache is not None:
        entry = cache.get(domain)
        if entry and (reference - entry['ts']).total_seconds() < CACHE_TTL_SECONDS:
            age_days = entry['age_days']
    if age_days is None and domain and network:
        age_days = domain_age_days(domain, fetch=fetch, now=reference)
        if cache is not None:
            cache[domain] = {'age_days': age_days, 'ts': reference}

    boost = 0
    reasons = []
    if not network:
        reasons.append('Network domain checks disabled; header evidence only')
    if age_days is not None and age_days < YOUNG_DOMAIN_DAYS:
        boost += 6
        reasons.append('Domain is only %d days old (young domain)' % age_days)
    failed = [name for name, value in auth.items() if value == 'fail']
    if failed:
        boost += min(len(failed) * 5, 10)
        reasons.append('Authentication failed: %s' % ', '.join(failed))
    if mx is False:
        boost += 4
        reasons.append('No mail server (MX record) found for the sender domain')
    boost = min(boost, DOMAIN_BOOST_CAP)

    signals_available = sum((
        age_days is not None,
        mx is not None,
        any(value != 'none' for value in auth.values()),
    ))
    if signals_available == 3:
        status = 'ok'
    elif signals_available == 0:
        status = 'unavailable'
        reasons.append('Domain intelligence unavailable; no threat assumed')
    else:
        status = 'partial'

    return {
        'domain': domain,
        'sender_domain': domain,
        'received_ips': received_ips,
        'spf': auth['spf'],
        'dkim': auth['dkim'],
        'dmarc': auth['dmarc'],
        'mx': mx,
        'age_days': age_days,
        'domain_boost': boost,
        'status': status,
        'reasons': reasons,
    }
