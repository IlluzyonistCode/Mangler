import collections
import concurrent.futures as cf
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from colorama import init, Fore, Style

init(autoreset=True)

APP_NAME = 'Mangler'

STATE_PATH = '/etc/mangler/state.json'
SERVICE_UNIT_PATH = '/etc/systemd/system/nfqws.service'
NFQWS_BIN = '/usr/local/bin/nfqws'
SINGBOX_CONFIG_PATH = '/etc/sing-box/config.json'
SINGBOX_CONF_DIR = '/etc/sing-box/conf.d'
PIHOLE_BACKUP_DIR = '/etc/mangler/pihole_backups'
BACKUP_KEEP_COUNT = 10

DEFAULT_SETTINGS = {
    'threads': 16,
    'tls_rounds': 3,
    'capture_duration': 20,
    'capture_iface': 'eth0',
    'socks_proxy': 'socks5h://127.0.0.1:11111',
    'nfqws_debug_duration': 15,
    'nfqws_default_desync': 'hostfakesplit',
    'nfqws_default_fooling': 'md5sig'
}

RESOLVERS = [
    ('cloudflare', 'udp', '1.1.1.1'),
    ('google', 'udp', '8.8.8.8'),
    ('quad9', 'udp', '9.9.9.9'),
    ('adguard', 'udp', '94.140.14.14'),
    ('opendns', 'udp', '208.67.222.222'),
    ('yandex', 'udp', '77.88.8.8'),
    ('alidns', 'udp', '223.5.5.5'),
    ('dnspod', 'udp', '119.29.29.29')
]

DOH = [
    ('cloudflare-doh', 'https://cloudflare-dns.com/dns-query'),
    ('google-doh', 'https://dns.google/dns-query'),
    ('quad9-doh', 'https://dns.quad9.net/dns-query'),
    ('adguard-doh', 'https://dns.adguard-dns.com/dns-query'),
    ('dnspod-doh', 'https://doh.pub/dns-query'),
    ('alidns-doh', 'https://dns.alidns.com/dns-query')
]

PRESETS = {
    'meta': [
        'instagram.com', 'www.instagram.com', 'graph.facebook.com',
        'graph-fallback.facebook.com', 'b-www.facebook.com', 'www.facebook.com',
        'm.facebook.com', 'rupload.facebook.com', 'rupload-fallback.facebook.com',
        'edge-mqtt.facebook.com', 'z-m-gateway.facebook.com', 'test-gateway.instagram.com',
        'threads.net', 'www.threads.net', 'www.fbsbx.com'
    ],
    'youtube': [
        'youtube.com', 'youtu.be', 'youtube-nocookie.com',
        'googlevideo.com', 'ytimg.com', 'ggpht.com'
    ],
    'discord': [
        'discord.com', 'discord.gg', 'discordapp.com',
        'discordapp.net', 'discord.media'
    ]
}

STICKY_HINTS = [
    'rupload.facebook.com', 'rupload-fallback.facebook.com'
]

REQUIRED_BINARIES = ['curl']

OPTIONAL_BINARIES = {
    'pihole-FTL': 'pihole override section',
    'nfqws': 'zapret / nfqws section',
    'sing-box': 'sing-box routes section',
    'tcpdump': 'capture and analyze section'
}


SCRIPT_NAME = sys.argv[0] if sys.argv and sys.argv[0] else APP_NAME + '.py'
PYTHON_NAME = os.path.basename(sys.executable) if sys.executable else 'python3'


def stamp():

    if sys.stdout.isatty():

        return ''

    return time.strftime('%Y-%m-%d %H:%M:%S') + ' '


def emit(color, text):
    print(color + stamp() + text + Style.RESET_ALL, flush=True)


def ok(text):
    emit(Fore.GREEN, text)


def warn(text):
    emit(Fore.YELLOW, text)


def err(text):
    emit(Fore.RED, text)


def info(text):
    emit(Fore.CYAN, text)


def muted(text):
    emit(Fore.WHITE + Style.DIM, text)


def hint(text):
    emit(Fore.WHITE + Style.DIM, 'tip: ' + text)


def plain(text):
    print(text, flush=True)


def pad(value, width):

    return str(value)[:width].ljust(width)


def clip(value, width):
    value = str(value)

    if len(value) <= width:

        return value

    return value[:width - 1] + '~'


def mask(value):
    value = str(value)

    if len(value) <= 8:

        return '*' * len(value)

    return value[:4] + '*' * (len(value) - 8) + value[-4:]


def header(text):
    print('')
    print(Fore.MAGENTA + Style.BRIGHT + text + Style.RESET_ALL)
    print(Fore.MAGENTA + Style.BRIGHT + '-' * len(text) + Style.RESET_ALL, flush=True)


def kv(label, value, level=None):
    colors = {'ok': Fore.GREEN, 'warn': Fore.YELLOW, 'err': Fore.RED}
    color = colors.get(level, Fore.CYAN)
    print(Fore.WHITE + Style.DIM + pad(label + ':', 26) + Style.RESET_ALL + color + str(value) + Style.RESET_ALL, flush=True)


def menu_item(key, text):
    label = pad(str(key) + '.', 4)

    if str(key) == '0':
        print(Fore.WHITE + Style.DIM + label + text + Style.RESET_ALL, flush=True)
    else:
        print(Fore.CYAN + Style.BRIGHT + label + Style.RESET_ALL + text, flush=True)


def print_banner(lines, tagline):
    print('')

    for line in lines:
        print(Fore.BLUE + Style.BRIGHT + line + Style.RESET_ALL)

    print(Fore.WHITE + Style.DIM + tagline + Style.RESET_ALL)
    print('', flush=True)


def run_hint(arguments=''):
    command = 'sudo ' + PYTHON_NAME + ' ' + SCRIPT_NAME

    if arguments:
        command += ' ' + arguments

    return command


def require_root():

    if os.geteuid() != 0:
        err(APP_NAME + ' changes system services, run it as root: ' + run_hint())
        sys.exit(1)


def pause():
    input(Fore.WHITE + Style.DIM + 'press enter to continue' + Style.RESET_ALL)


def ask(prompt):
    while True:
        try:
            value = input(Fore.CYAN + prompt + Style.RESET_ALL).strip()

        except UnicodeDecodeError:
            warn('the terminal sent characters I cannot read, switch the keyboard to English and try again')
            continue

        if '\ufffd' in value:
            warn('some characters could not be read, switch the keyboard to English and try again')
            continue

        return value


YES_WORDS = ('y', 'yes', '\u043d', '\u0434', '\u0434\u0430')
NO_WORDS = ('n', 'no', '\u0442', '\u043d\u0435\u0442')


def prepare_terminal():

    if hasattr(sys.stdin, 'reconfigure'):
        sys.stdin.reconfigure(errors='replace')


def clean_domain(raw):
    value = raw.strip().lower()
    link = re.match(r'^\[([^\]]+)\]\(.*\)$', value)

    if link:
        value = link.group(1)

    value = re.sub(r'^[a-z][a-z0-9+.-]*://', '', value)
    value = value.split('/', 1)[0].split('?', 1)[0]

    return value.strip('.')


def ask_list(prompt):
    raw = ask(prompt)

    return [item for item in re.split(r'[\s,;]+', raw) if item]


def ask_int(prompt, default, minimum=1):
    while True:
        raw = ask(prompt + ' [default ' + str(default) + ']> ')

        if not raw:

            return default

        if raw.isdigit() and int(raw) >= minimum:

            return int(raw)

        err('that needs to be a whole number, at least ' + str(minimum) + ', try again')


def ask_yes_no(prompt, default=False):
    suffix = ' [Y/n]> ' if default else ' [y/N]> '

    while True:
        raw = ask(prompt + suffix).lower()

        if not raw:

            return default

        if raw in YES_WORDS:

            return True

        if raw in NO_WORDS:

            return False

        err('answer y or n')


def confirm(prompt):
    warn(prompt)

    return ask_yes_no('are you sure you want to proceed', default=False)


def main_loop(options, on_error=None):
    while True:
        header('main menu')

        for code, name, description, func in options:
            menu_item(code, name + ' - ' + description)

        menu_item('0', 'exit')

        try:
            choice = ask('pick an option> ')

        except (EOFError, KeyboardInterrupt):
            plain('')

            return

        if choice == '0':
            plain('')
            info('see you around')

            return

        matched = None

        for code, name, description, func in options:

            if code == choice:
                matched = func
                break

        if matched is None:
            err('no such option, pick a number from the list')
            continue

        try:
            matched()

        except KeyboardInterrupt:
            plain('')
            warn('interrupted, back to the main menu')

        except Exception as exc:
            err('something went wrong: ' + str(exc))

            if on_error:
                on_error(exc)


BANNER_LINES = [
    '  __  __                 _           ',
    ' |  \\/  | __ _ _ __   __ _| | ___ _ __ ',
    ' | |\\/| |/ _` | \'_ \\ / _` | |/ _ \\ \'__|',
    ' | |  | | (_| | | | | (_| | |  __/ |   ',
    ' |_|  |_|\\__,_|_| |_|\\__, |_|\\___|_|   ',
    '                     |___/             '
]


def banner():
    print_banner(BANNER_LINES, 'censorship bypass control: zapret, sing-box, pihole, dns')


def normalize_domain(domain):

    return clean_domain(domain)


def ask_domain_list(prompt):

    return [normalize_domain(item) for item in ask_list(prompt)]


def safe_call(func, *args, **kwargs):
    try:

        return True, func(*args, **kwargs)
    except Exception as exc:

        return False, exc


def load_state():
    fresh = {'domains': {}, 'history': [], 'settings': dict(DEFAULT_SETTINGS)}

    if not os.path.exists(STATE_PATH):

        return fresh

    try:
        with open(STATE_PATH) as f:
            state = json.load(f)

        if not isinstance(state, dict):
            raise ValueError('state is not an object')

    except (OSError, ValueError):
        broken_path = STATE_PATH + '.broken.' + str(time.time_ns())

        try:
            shutil.copyfile(STATE_PATH, broken_path)
        except OSError:
            pass

        warn('state file was unreadable, a copy was kept at ' + broken_path + ', starting with an empty registry')
        save_state(fresh)

        return fresh

    state.setdefault('domains', {})
    state.setdefault('history', [])
    state.setdefault('settings', {})
    for key, value in DEFAULT_SETTINGS.items():
        state['settings'].setdefault(key, value)

    return state


def save_state(state):
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    tmp_path = STATE_PATH + '.tmp'

    with open(tmp_path, 'w') as f:
        json.dump(state, f, indent=2)

    os.replace(tmp_path, STATE_PATH)


def log_event(text):
    state = load_state()
    state['history'].append({'time': datetime.now(timezone.utc).isoformat(), 'text': text})
    state['history'] = state['history'][-500:]
    save_state(state)


def get_setting(name):
    state = load_state()

    return state['settings'].get(name, DEFAULT_SETTINGS.get(name))


def set_setting(name, value):
    state = load_state()
    state['settings'][name] = value
    save_state(state)


def set_domain(domain, fields):
    state = load_state()
    entry = state['domains'].setdefault(domain.strip().lower(), {})
    entry.update(fields)
    save_state(state)

    return entry


def get_domain(domain):
    state = load_state()

    return state['domains'].get(domain.strip().lower())


def list_domains():
    state = load_state()

    return state['domains']


def remove_domain_entry(domain):
    state = load_state()
    state['domains'].pop(domain.strip().lower(), None)
    save_state(state)


def save_state_to_file(path):
    state = load_state()
    with open(path, 'w') as f:
        json.dump(state, f, indent=2)


def load_state_from_file(path):
    with open(path) as f:
        state = json.load(f)

    if not isinstance(state, dict) or not isinstance(state.get('domains', {}), dict):
        raise ValueError('this file is not a Mangler state export')

    save_state(state)


def seed_defaults():
    state = load_state()

    for domain in PRESETS['youtube']:
        state['domains'].setdefault(domain, {'category': 'youtube', 'sticky': False})

    for domain in PRESETS['discord']:
        state['domains'].setdefault(domain, {'category': 'discord', 'sticky': False})

    for domain in PRESETS['meta']:
        sticky = domain in STICKY_HINTS
        state['domains'].setdefault(domain, {'category': 'meta', 'sticky': sticky})

    save_state(state)


def choose_domains(purpose_text):
    header('choose domains: ' + purpose_text)
    menu_item('1', 'meta preset (instagram, facebook, threads)')
    menu_item('2', 'youtube preset')
    menu_item('3', 'discord preset')
    menu_item('4', 'from your registry, by category')
    menu_item('5', 'type manually')
    menu_item('6', 'every domain in the registry')

    while True:
        choice = ask('pick a method> ')

        if choice == '1':

            return list(PRESETS['meta'])

        if choice == '2':

            return list(PRESETS['youtube'])

        if choice == '3':

            return list(PRESETS['discord'])

        if choice == '4':
            while True:
                category = ask('category name (meta / youtube / discord / your own)> ')
                registry = list_domains()
                result = [d for d, info_ in registry.items() if info_.get('category') == category]

                if result:

                    return result

                warn('no domains in the registry with that category')

                if not ask_yes_no('try another category', default=True):
                    break

            continue

        if choice == '5':

            return ask_domain_list('domains separated by spaces> ')

        if choice == '6':
            registry = list_domains()

            if not registry:
                warn('registry is empty, pick another method')
                continue

            return list(registry.keys())

        err('no such option, pick a number from the list')


def import_existing():
    discovered = []

    hosts_ok, hosts = safe_call(pihole_domains_present)

    if hosts_ok:
        for domain, ips in hosts.items():

            if get_domain(domain) is None:
                set_domain(domain, {'category': 'imported', 'sticky': len(ips) == 1})
                discovered.append(domain + ' (from pihole override)')

    hostlist_ok, hostlist = safe_call(zapret_read_hostlist)

    if hostlist_ok:
        for domain in hostlist:

            if get_domain(domain) is None:
                set_domain(domain, {'category': 'imported', 'sticky': False})
                discovered.append(domain + ' (from zapret hostlist)')

    config_ok, config = safe_call(singbox_load_config)

    if config_ok:
        for rule in singbox_list_domain_rules(config):
            for domain in sorted(singbox_rule_names(rule)):

                if get_domain(domain) is None:
                    set_domain(domain, {'category': 'imported', 'sticky': False})
                    discovered.append(domain + ' (from sing-box routes)')

    return discovered


def audit():
    issues = []
    registry = list_domains()

    hosts_ok, hosts = safe_call(pihole_domains_present)

    if hosts_ok:
        for domain, fields in registry.items():

            if fields.get('sticky') and domain in hosts and len(hosts[domain]) > 1:
                issues.append(
                    domain + ' is marked sticky in the registry but override currently has '
                    + str(len(hosts[domain])) + ' IPs, this can break multi-step protocols'
                )

    config_ok, config = safe_call(singbox_load_config)

    if config_ok:
        for rule in singbox_exact_rules(config):
            issues.append(
                'sing-box rule for ' + ', '.join(rule['domain']) + ' (' + str(rule.get('outbound')) + ') matches exact names only, '
                + 'subdomains are not covered, sing-box routes (6) > convert (4) turns it into a suffix rule'
            )

    return issues


def check_dependencies():
    missing_required = [b for b in REQUIRED_BINARIES if shutil.which(b) is None]

    if missing_required:
        err('missing required programs: ' + ', '.join(missing_required))
        err('Mangler cannot run without them, install them and restart')
        sys.exit(1)

    for binary, purpose in OPTIONAL_BINARIES.items():

        if shutil.which(binary) is None:
            warn(binary + ' not found on this system, unavailable: ' + purpose)


def default_resolvers(include_vpn):
    resolvers = list(RESOLVERS)

    for name, url in DOH:
        resolvers.append((name, 'doh', url))

        if include_vpn:
            resolvers.append((name + '@vpn', 'doh-vpn', url))

    return resolvers


def build_query(name):
    head = struct.pack('>HHHHHH', random.randint(0, 0xFFFF), 0x0100, 1, 0, 0, 0)
    qname = b''.join(bytes([len(p)]) + p.encode() for p in name.rstrip('.').split('.')) + b'\x00'

    return head + qname + struct.pack('>HH', 1, 1)


def skip_name(msg, off):
    while True:
        length = msg[off]

        if length == 0:

            return off + 1

        if length & 0xC0 == 0xC0:

            return off + 2

        off += 1 + length


def parse_a(msg):

    if len(msg) < 12:

        return None

    header_id, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', msg[:12])

    if not flags & 0x8000:

        return None

    if flags & 0xF:

        return []

    ips = []
    off = 12

    try:
        for i in range(qd):
            off = skip_name(msg, off) + 4

        for i in range(an):
            off = skip_name(msg, off)
            rtype, rclass, ttl, rdlen = struct.unpack('>HHIH', msg[off:off + 10])
            off += 10

            if rtype == 1 and rdlen == 4:
                ips.append(socket.inet_ntoa(msg[off:off + 4]))

            off += rdlen

    except (struct.error, IndexError):
        pass

    return ips


def q_udp(addr, name):
    host, sep, port = addr.partition('#')
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)

    try:
        sock.sendto(build_query(name), (host, int(port or 53)))

        return parse_a(sock.recvfrom(4096)[0])

    except OSError:

        return None

    finally:
        sock.close()


def q_doh(url, name, via_vpn):
    cmd = ['curl', '-s', '--max-time', '8']

    if via_vpn:
        cmd += ['-x', get_setting('socks_proxy')]

    cmd += [
        '-H', 'content-type: application/dns-message',
        '-H', 'accept: application/dns-message',
        '--data-binary', '@-', url
    ]

    try:
        result = subprocess.run(cmd, input=build_query(name), capture_output=True, timeout=12)

    except subprocess.TimeoutExpired:

        return None

    if result.returncode != 0:

        return None

    return parse_a(result.stdout)


def resolve_one(job):
    resolver, domain = job
    name, kind, addr = resolver

    try:

        if kind == 'udp':
            ips = q_udp(addr, domain)
        else:
            ips = q_doh(addr, domain, kind == 'doh-vpn')

    except (ValueError, OSError, subprocess.SubprocessError):
        ips = None

    return name, domain, ips


def is_public(ip):
    try:

        return ipaddress.ip_address(ip).is_global

    except ValueError:

        return False


def discover(domains, resolvers, threads):
    jobs = [(r, d) for r in resolvers for d in domains]
    by_domain = collections.defaultdict(set)

    with cf.ThreadPoolExecutor(threads) as pool:
        for name, domain, ips in pool.map(resolve_one, jobs):
            for ip in ips or []:

                if is_public(ip):
                    by_domain[domain].add(ip)

    return dict(by_domain)


def tcp_ok(ip, port=443, timeout=4):
    try:
        with socket.create_connection((ip, port), timeout=timeout):

            return True

    except OSError:

        return False


def check_alive(ips, threads):
    with cf.ThreadPoolExecutor(threads) as pool:
        results = list(pool.map(lambda ip: tcp_ok(ip), ips))

    return dict(zip(ips, results))


def tls_once(domain, ip, timeout=7):
    result = subprocess.run(
        [
            'curl', '-sI', '--connect-timeout', '4', '--max-time', str(timeout),
            '--resolve', domain + ':443:' + ip, 'https://' + domain + '/', '-o', '/dev/null'
        ],
        capture_output=True
    )

    return result.returncode


def score_pair(pair, rounds, delay=0.4):
    domain, ip = pair

    if tls_once(domain, ip) != 0:

        return pair, 0

    score = 1

    for i in range(rounds - 1):
        time.sleep(delay)

        if tls_once(domain, ip) == 0:
            score += 1

    return pair, score


def score_pairs(pairs, threads, rounds):
    scores = {}

    with cf.ThreadPoolExecutor(threads) as pool:
        for pair, score in pool.map(lambda p: score_pair(p, rounds), pairs):
            scores[pair] = score

    return scores


def full_scan(domains, quick, rounds, include_vpn):
    threads = get_setting('threads')
    resolvers = default_resolvers(include_vpn)
    by_domain = discover(domains, resolvers, threads)

    all_ips = sorted({ip for ips in by_domain.values() for ip in ips})
    alive = check_alive(all_ips, threads)
    alive_ips = [ip for ip in all_ips if alive.get(ip)]

    if quick:
        pairs = [(d, ip) for d in domains for ip in sorted(by_domain.get(d, [])) if alive.get(ip)]
    else:
        pairs = [(d, ip) for d in domains for ip in alive_ips]

    scores = score_pairs(pairs, threads, rounds)

    report = {}
    for d in domains:
        candidates = [ip for ip in alive_ips if scores.get((d, ip), 0) == rounds]
        partial = [ip for ip in alive_ips if 0 < scores.get((d, ip), 0) < rounds]
        report[d] = {'full': candidates, 'partial': partial}

    return report, scores


def pihole_read_hosts():
    result = subprocess.run(['pihole-FTL', '--config', 'dns.hosts'], capture_output=True, text=True)

    if result.returncode != 0:
        raise RuntimeError('pihole-FTL could not read dns.hosts: ' + (result.stderr or result.stdout).strip())

    text = result.stdout.strip()
    text = text.strip('[]').strip()

    if not text:

        return []

    pairs = []
    for item in text.split(','):
        item = item.strip().strip(chr(34))

        if not item:
            continue
        parts = item.split()

        if len(parts) < 2:
            raise RuntimeError('unrecognised dns.hosts entry, stopping so nothing gets lost: ' + item)
        for name in parts[1:]:
            pairs.append((parts[0], name))

    return pairs


def pihole_write_hosts(pairs):
    entries = [ip + ' ' + domain for ip, domain in pairs]
    payload = json.dumps(entries)
    subprocess.run(['pihole-FTL', '--config', 'dns.hosts', payload], check=True)
    subprocess.run(['pihole', 'reloaddns'], check=True)


def prune_backups(directory, prefix, keep=BACKUP_KEEP_COUNT):

    if not os.path.isdir(directory):

        return

    candidates = sorted(f for f in os.listdir(directory) if f.startswith(prefix))
    excess = len(candidates) - keep

    for name in candidates[:max(excess, 0)]:
        os.remove(os.path.join(directory, name))


def pihole_backup(pairs):
    os.makedirs(PIHOLE_BACKUP_DIR, exist_ok=True)
    backup_path = os.path.join(PIHOLE_BACKUP_DIR, str(time.time_ns()) + '.json')

    with open(backup_path, 'w') as f:
        json.dump(pairs, f, indent=2)

    prune_backups(PIHOLE_BACKUP_DIR, '')

    return backup_path


def pihole_list_backups():

    if not os.path.isdir(PIHOLE_BACKUP_DIR):

        return []

    return sorted(os.listdir(PIHOLE_BACKUP_DIR))


def pihole_restore_backup(name):
    path = os.path.join(PIHOLE_BACKUP_DIR, os.path.basename(name))

    with open(path) as f:
        raw_pairs = json.load(f)

    pairs = []
    for item in raw_pairs:

        if len(item) != 2:
            raise ValueError('the backup contains a broken entry: ' + str(item))
        pairs.append((item[0], item[1]))

    pihole_backup(pihole_read_hosts())
    pihole_write_hosts(pairs)

    return pairs


def pihole_set_domain_ips(domain, ips, sticky):
    pairs = pihole_read_hosts()
    pihole_backup(pairs)
    pairs = [p for p in pairs if p[1] != domain]

    use_ips = ips[:1] if sticky else ips
    for ip in use_ips:
        pairs.append((ip, domain))

    pihole_write_hosts(pairs)

    return pairs


def pihole_remove_domain(domain):
    pairs = pihole_read_hosts()
    pihole_backup(pairs)
    pairs = [p for p in pairs if p[1] != domain]
    pihole_write_hosts(pairs)

    return pairs


def pihole_domains_present():
    pairs = pihole_read_hosts()
    result = {}

    for ip, domain in pairs:
        result.setdefault(domain, []).append(ip)

    return result


def zapret_status():
    result = subprocess.run(['systemctl', 'is-active', 'nfqws'], capture_output=True, text=True)

    return result.stdout.strip()


def zapret_read_hostlist():
    with open(SERVICE_UNIT_PATH) as f:
        content = f.read()

    match = re.search(r'--hostlist-domains=([^\s\\]+)', content)

    if not match:

        return []

    return match.group(1).split(',')


def zapret_read_strategy():
    with open(SERVICE_UNIT_PATH) as f:
        content = f.read()

    desync = re.search(r'--dpi-desync=([^\s\\]+)', content)
    fooling = re.search(r'--dpi-desync-fooling=([^\s\\]+)', content)

    return desync.group(1) if desync else None, fooling.group(1) if fooling else None


def zapret_backup_unit():
    directory = os.path.dirname(SERVICE_UNIT_PATH)
    base = os.path.basename(SERVICE_UNIT_PATH)
    backup_path = SERVICE_UNIT_PATH + '.bak.' + str(time.time_ns())
    shutil.copyfile(SERVICE_UNIT_PATH, backup_path)
    prune_backups(directory, base + '.bak.')

    return backup_path


def zapret_write_hostlist(domains):
    pattern = r'--hostlist-domains=[^\s\\]+'

    with open(SERVICE_UNIT_PATH) as f:
        content = f.read()

    if not re.search(pattern, content):
        raise RuntimeError('the nfqws unit has no --hostlist-domains argument to update')

    zapret_backup_unit()
    new_value = ','.join(domains)
    content = re.sub(pattern, lambda match: '--hostlist-domains=' + new_value, content)
    tmp_path = SERVICE_UNIT_PATH + '.tmp'

    with open(tmp_path, 'w') as f:
        f.write(content)

    shutil.copymode(SERVICE_UNIT_PATH, tmp_path)
    os.replace(tmp_path, SERVICE_UNIT_PATH)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)


def zapret_add_domains(domains):
    current = zapret_read_hostlist()
    changed = False

    for d in domains:

        if d not in current:
            current.append(d)
            changed = True

    if changed:
        zapret_write_hostlist(current)

    return current


def zapret_remove_domains(domains):
    current = zapret_read_hostlist()
    remaining = [d for d in current if d not in domains]

    if not remaining:
        raise RuntimeError('refusing to leave the hostlist empty, nfqws would break')

    if len(remaining) != len(current):
        zapret_write_hostlist(remaining)

    return remaining


def zapret_restart():
    subprocess.run(['systemctl', 'restart', 'nfqws'], check=True)


def zapret_run_debug(hostlist_domains, desync, fooling, duration):
    subprocess.run(['systemctl', 'stop', 'nfqws'])

    try:
        cmd = [
            NFQWS_BIN, '--qnum=200', '--filter-tcp=443',
            '--hostlist-domains=' + ','.join(hostlist_domains),
            '--dpi-desync=' + desync,
            '--dpi-desync-fooling=' + fooling,
            '--debug=1'
        ]

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        try:
            time.sleep(duration)

        finally:
            proc.terminate()

        try:
            output, dummy = proc.communicate(timeout=5)

        except subprocess.TimeoutExpired:
            proc.kill()
            output, dummy = proc.communicate()

    finally:
        subprocess.run(['systemctl', 'start', 'nfqws'])

    return output


def zapret_parse_debug(output):
    results = {}
    current_host = None

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if line.startswith('hostname:'):
            current_host = line.split(':', 1)[1].strip()
            results.setdefault(current_host, {'seen': 0, 'desync_applied': 0, 'pass_unmodified': 0, 'dropped': 0})
            results[current_host]['seen'] += 1

        elif current_host and 'sending hostfakesplit' in line:
            results[current_host]['desync_applied'] += 1

        elif current_host and line.startswith('packet:') and 'pass unmodified' in line:
            results[current_host]['pass_unmodified'] += 1

        elif current_host and line.startswith('packet:') and line.endswith('drop'):
            results[current_host]['dropped'] += 1

    return results


def singbox_load_config(path=None):

    if path is None:
        path = SINGBOX_CONFIG_PATH

    with open(path) as f:

        return json.load(f)


def singbox_save_config(config, path=None):

    if path is None:
        path = SINGBOX_CONFIG_PATH

    tmp_path = path + '.tmp'

    with open(tmp_path, 'w') as f:
        json.dump(config, f, indent=4)

    if os.path.exists(path):
        shutil.copymode(path, tmp_path)

    os.replace(tmp_path, path)


def singbox_backup():
    directory = os.path.dirname(SINGBOX_CONFIG_PATH)
    base = os.path.basename(SINGBOX_CONFIG_PATH)
    backup_path = SINGBOX_CONFIG_PATH + '.bak.' + str(time.time_ns())
    shutil.copyfile(SINGBOX_CONFIG_PATH, backup_path)
    prune_backups(directory, base + '.bak.')

    return backup_path


def singbox_validate(path=None):

    if path is None:
        path = SINGBOX_CONFIG_PATH

    cmd = ['sing-box', 'check', '-c', path]

    if os.path.isdir(SINGBOX_CONF_DIR) and any(name.endswith('.json') for name in os.listdir(SINGBOX_CONF_DIR)):
        cmd += ['-C', SINGBOX_CONF_DIR]

    result = subprocess.run(cmd, capture_output=True, text=True)

    return result.returncode == 0, result.stdout + result.stderr


def singbox_restart():
    subprocess.run(['systemctl', 'restart', 'sing-box'], check=True)
    subprocess.run(['systemctl', 'restart', 'sing-box-rules.service'], check=True)


def singbox_find_dns_out_index(rules):
    for i, rule in enumerate(rules):

        if rule.get('protocol') == 'dns':

            return i

    return -1


def singbox_rule_names(rule):

    return set(rule.get('domain', [])) | set(rule.get('domain_suffix', []))


def singbox_remove_rule_for_domains(config, domains):
    domains_set = set(domains)
    rules = config['route']['rules']
    config['route']['rules'] = [r for r in rules if not domains_set or singbox_rule_names(r) != domains_set]

    return config


def singbox_set_outbound(config, domains, outbound, block_quic):
    config = singbox_remove_rule_for_domains(config, domains)
    rules = config['route']['rules']
    insert_at = singbox_find_dns_out_index(rules) + 1

    new_rules = []

    if block_quic:
        new_rules.append({'domain_suffix': list(domains), 'network': 'udp', 'port': 443, 'outbound': 'block'})
    new_rules.append({'domain_suffix': list(domains), 'outbound': outbound})

    for offset, rule in enumerate(new_rules):
        rules.insert(insert_at + offset, rule)

    return config


def singbox_list_domain_rules(config):
    rules = config['route']['rules']

    return [r for r in rules if 'domain' in r or 'domain_suffix' in r]


def singbox_exact_rules(config):

    return [r for r in config['route']['rules'] if r.get('domain')]


def singbox_convert_to_suffix(config):
    converted = 0

    for rule in config['route']['rules']:

        if not rule.get('domain'):
            continue

        merged = list(rule.get('domain_suffix', []))

        for name in rule['domain']:

            if name not in merged:
                merged.append(name)

        rule['domain_suffix'] = merged
        del rule['domain']
        converted += 1

    return converted


def singbox_overlapping_rules(config, domains, outbound):
    wanted = set(domains)
    found = []

    for rule in singbox_list_domain_rules(config):
        names = singbox_rule_names(rule)

        if names == wanted or rule.get('outbound') == outbound:
            continue

        for name in sorted(names):
            for domain in sorted(wanted):

                if name == domain or name.endswith('.' + domain) or domain.endswith('.' + name):
                    found.append((str(rule.get('outbound')), name, domain))

    return found


def run_singbox_change(mutator, log_text):
    apply_ok, result = safe_call(singbox_apply_change, mutator)

    if not apply_ok:
        err('failed: ' + str(result))

        return False

    valid, output, backup_path, broken_path = result
    log_event(log_text + ' ok=' + str(valid))
    info('backup saved to ' + backup_path)

    if valid:
        ok('applied and restarted')

        return True

    err('the change failed (check or startup), rolled back to the backup automatically')
    err('the broken version was kept for review at ' + str(broken_path))
    plain(output)

    return False


def singbox_is_active():
    result = subprocess.run(['systemctl', 'is-active', 'sing-box'], capture_output=True, text=True)

    return result.stdout.strip() == 'active'


def singbox_apply_change(mutator):
    config = singbox_load_config()
    backup_path = singbox_backup()

    mutator(config)
    singbox_save_config(config)

    valid, output = singbox_validate()

    if not valid:
        broken_path = SINGBOX_CONFIG_PATH + '.broken.' + str(time.time_ns())
        shutil.copyfile(SINGBOX_CONFIG_PATH, broken_path)
        shutil.copyfile(backup_path, SINGBOX_CONFIG_PATH)

        return False, output, backup_path, broken_path

    try:
        singbox_restart()
        time.sleep(3)
        alive = singbox_is_active()

    except subprocess.CalledProcessError:
        alive = False

    if not alive:
        broken_path = SINGBOX_CONFIG_PATH + '.broken.' + str(time.time_ns())
        shutil.copyfile(SINGBOX_CONFIG_PATH, broken_path)
        shutil.copyfile(backup_path, SINGBOX_CONFIG_PATH)
        safe_call(singbox_restart)

        return False, 'sing-box did not start with the new config, the previous one was restored', backup_path, broken_path

    return True, output, backup_path, None


def capture_run(host, nets, duration, out_path, iface):
    net_filter = ' or '.join('net ' + n for n in nets)
    expr = 'host ' + host + ' and (port 53 or ' + net_filter + ')'
    cmd = ['tcpdump', '-i', iface, '-n', expr, '-w', out_path]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

    try:
        time.sleep(duration)

    finally:
        proc.send_signal(signal.SIGINT)
        dummy, stderr_text = proc.communicate()

    if proc.returncode != 0:
        raise RuntimeError('tcpdump failed: ' + stderr_text.strip()[-200:])

    return out_path


def capture_analyze(pcap_path):
    result = subprocess.run(['tcpdump', '-nr', pcap_path, '-v'], capture_output=True, text=True)
    lines = result.stdout.splitlines()

    rst = [l for l in lines if 'Flags [R' in l]
    fin = [l for l in lines if 'Flags [F' in l]
    retrans = [l for l in lines if 'retrans' in l.lower()]

    return {
        'total_lines': len(lines),
        'rst_count': len(rst),
        'fin_count': len(fin),
        'retrans_count': len(retrans),
        'rst_lines': rst[:20],
        'clean': len(rst) == 0
    }


def menu_status():
    header('current status')

    state = load_state()
    tracked = len(state['domains'])
    kv('domains tracked', tracked)

    status_ok, result = safe_call(zapret_status)

    if status_ok:
        kv('zapret (nfqws)', result or 'unknown', 'ok' if result == 'active' else 'warn')
        strategy_ok, strategy = safe_call(zapret_read_strategy)

        if strategy_ok:
            desync, fooling = strategy
            kv('zapret strategy', str(desync) + ' / ' + str(fooling))
    else:
        kv('zapret (nfqws)', 'unavailable: ' + str(result), 'warn')

    if shutil.which('sing-box'):
        active_ok, active = safe_call(singbox_is_active)

        if active_ok:
            kv('sing-box', 'active' if active else 'not active', 'ok' if active else 'warn')

    hosts_ok, hosts = safe_call(pihole_domains_present)

    if hosts_ok:
        kv('pihole override entries', len(hosts))
        for domain, ips in hosts.items():
            muted('  ' + domain + ' -> ' + ', '.join(ips))

        if hosts and tracked == 0:
            plain('')
            hint('the registry is empty, but pihole already has ' + str(len(hosts)) + ' entries. Open domain registry (2), then import (5) to pull them in')
    else:
        kv('pihole override entries', 'unavailable: ' + str(hosts), 'warn')

    pause()


def menu_help():
    header('what this program does')

    plain('Mangler brings together everything you usually end up doing by')
    plain('hand in a console when censorship bypass breaks: Instagram,')
    plain('YouTube, Discord and so on.')
    plain('')
    plain('status           - quick overview: what is running, what is overridden')
    plain('domain registry  - the list of domains you keep track of')
    plain('scan domains     - find working IPs for domains across many resolvers')
    plain('pihole override  - safely write found IPs into Pi-hole')
    plain('zapret / nfqws   - manage DPI bypass, hostlist, debug mode')
    plain('sing-box routes  - which channel (direct/proxy) a domain takes')
    plain('capture/analyze  - record and inspect traffic when something is off')
    plain('wizard           - walks the whole path by itself, step by step')
    plain('audit            - flags registry entries that drifted from reality')
    plain('settings         - fine tuning (threads, timeouts, interface, state backup)')
    plain('history          - a log of everything that happened here')
    plain('')
    plain('not sure where to start, just run the wizard, it will ask everything itself')

    pause()


def menu_domains():
    while True:
        header('domain registry')
        menu_item('1', 'show the list')
        menu_item('2', 'add or edit a domain')
        menu_item('3', 'remove a domain from the registry')
        menu_item('4', 'fill the registry with default presets')
        menu_item('5', 'import domains already configured in pihole / zapret / sing-box')
        menu_item('0', 'back')

        choice = ask('pick an option> ')

        if choice == '1':
            items = list_domains()

            if not items:
                warn('registry is empty, pick option 4 to fill it with defaults')
            else:
                for domain, fields in items.items():
                    category = fields.get('category', 'no category')
                    sticky = fields.get('sticky', False)
                    sticky_text = 'yes' if sticky else 'no'
                    plain(domain)
                    muted('  category: ' + category + '   sticky: ' + sticky_text)
            pause()

        elif choice == '2':
            domain = normalize_domain(ask('domain> '))

            if not domain:
                err('domain cannot be empty')
                continue

            category = ask('category, for example meta / youtube / discord (enter to skip)> ')
            sticky_answer = ask_yes_no('is this a multi-step protocol (like rupload) that needs one IP, no round-robin')

            fields = {'sticky': sticky_answer}

            if category:
                fields['category'] = category

            entry = set_domain(domain, fields)
            log_event('registry entry updated: ' + domain)
            ok('saved: ' + json.dumps(entry))

        elif choice == '3':
            domain = normalize_domain(ask('domain> '))

            if confirm('remove ' + domain + ' from the local registry (this does not touch override or nfqws)'):
                remove_domain_entry(domain)
                log_event('removed from registry: ' + domain)
                ok('removed')

        elif choice == '4':
            seed_defaults()
            log_event('registry filled with default presets')
            ok('done, meta / youtube / discord presets added to the registry')

        elif choice == '5':
            info('reading pihole override, zapret hostlist and sing-box routes')
            discovered = import_existing()

            if not discovered:
                warn('nothing new found, the registry already covers everything configured')
            else:
                for line in discovered:
                    ok('  ' + line)
                log_event('imported ' + str(len(discovered)) + ' domains from existing configuration')
                ok('imported ' + str(len(discovered)) + ' domains into the registry')
            pause()

        elif choice == '0':

            return

        else:
            err('no such option')


def menu_settings():
    while True:
        header('settings')

        state = load_state()
        settings = state['settings']

        for key in DEFAULT_SETTINGS:
            plain(key + ' = ' + str(settings.get(key)))

        plain('')
        plain('type a setting name to change it, export / import to back up the whole state, or 0 to go back')

        choice = ask('setting> ')

        if choice == '0':

            return

        if choice == 'export':
            save_path = ask('file path to export the whole state to> ')
            export_ok, result = safe_call(save_state_to_file, save_path)

            if export_ok:
                ok('exported to ' + save_path)
            else:
                err('failed: ' + str(result))
            continue

        if choice == 'import':
            load_path = ask('file path to import state from> ')

            if not confirm('this replaces the entire current registry, settings and history'):
                continue
            import_ok, result = safe_call(load_state_from_file, load_path)

            if import_ok:
                ok('imported, you may want to restart Mangler')
            else:
                err('failed: ' + str(result))
            continue

        if choice not in DEFAULT_SETTINGS:
            err('no such setting')
            continue

        new_value_raw = ask('new value for ' + choice + '> ')

        if isinstance(DEFAULT_SETTINGS[choice], int):

            if not new_value_raw.isdigit():
                err('this setting needs a whole number')
                continue
            new_value = int(new_value_raw)

            if new_value < 1:
                err('this setting needs to be at least 1, zero or negative would break things')
                continue
        else:
            new_value = new_value_raw

        set_setting(choice, new_value)
        log_event('setting changed: ' + choice + ' = ' + str(new_value))
        ok('saved')


def menu_history():
    header('action log')

    state = load_state()
    entries = state['history'][-50:]

    if not entries:
        warn('log is empty')
    else:
        for entry in entries:
            plain(entry['time'] + '  ' + entry['text'])

    pause()


def menu_scan():
    while True:
        header('scan domains')
        menu_item('1', 'run a scan')
        menu_item('0', 'back')

        choice = ask('pick an option> ')

        if choice == '1':
            domains = choose_domains('who are we scanning')

            if not domains:
                warn('domain list is empty')
                continue

            quick = ask_yes_no('quick mode, only check what the domain itself resolves to', default=True)
            rounds = ask_int('how many TLS rounds per check', get_setting('tls_rounds'))
            include_vpn = ask_yes_no('also include DoH resolvers through the VPN', default=False)

            info('scanning, this can take from a minute to several, do not close this')
            scan_ok, result = safe_call(full_scan, domains, quick, rounds, include_vpn)

            if not scan_ok:
                err('scan failed: ' + str(result))
                continue

            report, scores = result

            for d in domains:
                info_entry = report.get(d, {'full': [], 'partial': []})
                plain(d)

                if info_entry['full']:
                    for ip in info_entry['full']:
                        ok('  ' + ip + '   fully working')
                else:
                    warn('  no fully working IP found')

                for ip in info_entry['partial']:
                    muted('  ' + ip + '   partially working, questionable')

            log_event('scan run over ' + str(len(domains)) + ' domains')

            if ask_yes_no('save a detailed report to a file'):
                save_path = ask('file path> ')
                flat_scores = {k[0] + '|' + k[1]: v for k, v in scores.items()}
                with open(save_path, 'w') as f:
                    json.dump({'report': report, 'scores': flat_scores}, f, indent=2)
                ok('saved to ' + save_path)

        elif choice == '0':

            return

        else:
            err('no such option')


def menu_override():
    while True:
        header('pihole override')
        menu_item('1', 'show the current override')
        menu_item('2', 'set IPs for a domain')
        menu_item('3', 'remove a domain from override')
        menu_item('4', 'list backups (made automatically before every change)')
        menu_item('5', 'restore a backup')
        menu_item('0', 'back')

        choice = ask('pick an option> ')

        if choice == '1':
            hosts_ok, hosts = safe_call(pihole_domains_present)

            if not hosts_ok:
                err('could not read override: ' + str(hosts))
            elif not hosts:
                warn('override is currently empty')
            else:
                for domain, ips in hosts.items():
                    plain(domain + ' -> ' + ', '.join(ips))
            pause()

        elif choice == '2':
            domain = normalize_domain(ask('domain> '))

            if not domain:
                err('domain cannot be empty')
                continue

            ips = []
            for item in ask_list('IP addresses separated by spaces (sticky domains keep only the first one)> '):
                try:
                    ips.append(str(ipaddress.ip_address(item)))
                except ValueError:
                    err('not an IP address, skipped: ' + item)

            if not ips:
                err('need at least one IP')
                continue

            registry_entry = get_domain(domain) or {}
            sticky = ask_yes_no(
                'is this a sticky domain with a multi-step protocol (like rupload), one IP instead of several',
                default=bool(registry_entry.get('sticky'))
            )

            warn('domain ' + domain + ' will be rewritten to: ' + ', '.join(ips[:1] if sticky else ips))

            if not confirm('this will change the current override for this domain'):
                continue

            apply_ok, result = safe_call(pihole_set_domain_ips, domain, ips, sticky)

            if apply_ok:
                set_domain(domain, {'sticky': sticky, 'last_ips': ips})
                log_event('override set for ' + domain + ' -> ' + ','.join(ips) + ' sticky=' + str(sticky))
                ok('applied')
            else:
                err('failed to apply: ' + str(result))

        elif choice == '3':
            domain = normalize_domain(ask('domain> '))

            if confirm('remove override for ' + domain + ', it will resolve normally again'):
                remove_ok, result = safe_call(pihole_remove_domain, domain)

                if remove_ok:
                    log_event('override removed for ' + domain)
                    ok('removed')
                else:
                    err('failed: ' + str(result))

        elif choice == '4':
            backups = pihole_list_backups()

            if not backups:
                warn('no backups yet, they are made automatically before every change')
            else:
                for name in backups:
                    plain(name)
            pause()

        elif choice == '5':
            backups = pihole_list_backups()

            if not backups:
                warn('no backups available')
                continue

            for name in backups:
                plain(name)

            name = ask('backup file name to restore> ')

            if name not in backups:
                err('no such backup')
                continue

            if not confirm('this will fully replace the current override with the contents of this backup'):
                continue

            restore_ok, result = safe_call(pihole_restore_backup, name)

            if restore_ok:
                log_event('override restored from backup ' + name)
                ok('restored')
            else:
                err('failed: ' + str(result))

        elif choice == '0':

            return

        else:
            err('no such option')


def menu_zapret():
    while True:
        header('zapret / nfqws')
        menu_item('1', 'status')
        menu_item('2', 'add domains to hostlist')
        menu_item('3', 'remove domains from hostlist')
        menu_item('4', 'debug capture (temporarily stops the running nfqws)')
        menu_item('0', 'back')

        choice = ask('pick an option> ')

        if choice == '1':
            status_ok, status_value = safe_call(zapret_status)
            hostlist_ok, hostlist_value = safe_call(zapret_read_hostlist)
            strategy_ok, strategy_value = safe_call(zapret_read_strategy)

            if status_ok:
                info('active: ' + status_value)

            if hostlist_ok:
                info('hostlist: ' + ', '.join(hostlist_value))

            if strategy_ok:
                desync, fooling = strategy_value
                info('strategy: ' + str(desync) + ' / ' + str(fooling))

            pause()

        elif choice == '2':
            domains = choose_domains('who are we adding to the nfqws hostlist')

            if not domains:
                continue

            if not confirm('nfqws will be restarted with the updated hostlist'):
                continue

            add_ok, current = safe_call(zapret_add_domains, domains)

            if add_ok:
                restart_ok, restart_result = safe_call(zapret_restart)

                if not restart_ok:
                    err('hostlist saved, but nfqws did not restart: ' + str(restart_result))
                log_event('zapret hostlist added domains: ' + ','.join(domains))
                ok('hostlist is now: ' + ', '.join(current))
            else:
                err('failed: ' + str(current))

        elif choice == '3':
            domains = ask_domain_list('which domains to remove from hostlist, separated by spaces> ')

            if not domains:
                continue

            if not confirm('nfqws will be restarted with the updated hostlist'):
                continue

            remove_ok, current = safe_call(zapret_remove_domains, domains)

            if remove_ok:
                restart_ok, restart_result = safe_call(zapret_restart)

                if not restart_ok:
                    err('hostlist saved, but nfqws did not restart: ' + str(restart_result))
                log_event('zapret hostlist removed domains: ' + ','.join(domains))
                ok('hostlist is now: ' + ', '.join(current))
            else:
                err('failed: ' + str(current))

        elif choice == '4':
            domains = ask_domain_list('which domains to check in debug mode, separated by spaces> ')

            if not domains:
                continue

            desync = ask('desync strategy (enter for default)> ') or get_setting('nfqws_default_desync')
            fooling = ask('fooling (enter for default)> ') or get_setting('nfqws_default_fooling')
            duration = ask_int('how many seconds to stay in debug mode', get_setting('nfqws_debug_duration'))

            if not confirm('the running nfqws will be stopped for a while, bypass will be off during that time'):
                continue

            info('debug mode running, now is the time to reproduce the problem on the device')
            debug_ok, output = safe_call(zapret_run_debug, domains, desync, fooling, duration)

            if not debug_ok:
                err('failed: ' + str(output))
                continue

            parsed = zapret_parse_debug(output)
            plain(json.dumps(parsed, indent=2))

            if ask_yes_no('save the raw log to a file'):
                save_path = ask('file path> ')
                with open(save_path, 'w') as f:
                    f.write(output)
                ok('saved to ' + save_path)

        elif choice == '0':

            return

        else:
            err('no such option')


def menu_singbox():
    while True:
        header('sing-box routes')
        menu_item('1', 'show current domain rules')
        menu_item('2', 'set outbound for domains')
        menu_item('3', 'remove the rule for domains')
        menu_item('4', 'convert exact-name rules to suffix rules (they then cover subdomains)')
        menu_item('0', 'back')

        choice = ask('pick an option> ')

        if choice == '1':
            load_ok, config = safe_call(singbox_load_config)

            if not load_ok:
                err('could not read config.json: ' + str(config))
                continue

            rules = singbox_list_domain_rules(config)
            plain(json.dumps(rules, indent=2))

            exact = singbox_exact_rules(config)

            if exact:
                plain('')
                warn(str(len(exact)) + ' rule(s) use exact names and do not cover subdomains, option 4 converts them to suffix rules')

            pause()

        elif choice == '2':
            domains = choose_domains('whose route are we changing')

            if not domains:
                continue

            menu_item('1', 'direct (no VPN)')
            menu_item('2', 'proxy (through VLESS)')
            menu_item('3', 'block (cut it off entirely)')
            outbound_choice = ask('outbound> ')
            outbound_map = {'1': 'direct', '2': 'proxy', '3': 'block'}

            if outbound_choice not in outbound_map:
                err('no such option')
                continue

            outbound = outbound_map[outbound_choice]
            block_quic = ask_yes_no('also block QUIC (UDP:443) for these domains')

            load_ok, current_config = safe_call(singbox_load_config)

            if load_ok:
                for other_outbound, name, domain in singbox_overlapping_rules(current_config, domains, outbound):
                    warn('overlap: an existing rule for ' + name + ' goes through ' + other_outbound + ', it also touches ' + domain + ', the rule listed first wins and new rules are placed first')

            warn('domains ' + ', '.join(domains) + ' and all their subdomains will go through ' + outbound)

            if not confirm('config.json will change, sing-box will restart, a backup will be made automatically'):
                continue

            def mutator(config):
                singbox_set_outbound(config, domains, outbound, block_quic)

            run_singbox_change(mutator, 'singbox route ' + ','.join(domains) + ' -> ' + outbound)

        elif choice == '3':
            domains = ask_domain_list('remove the rule for which domains, separated by spaces> ')

            if not domains:
                continue

            if not confirm('config.json will change, sing-box will restart'):
                continue

            def mutator(config):
                singbox_remove_rule_for_domains(config, domains)

            run_singbox_change(mutator, 'singbox rule removed for ' + ','.join(domains))

        elif choice == '4':
            load_ok, config = safe_call(singbox_load_config)

            if not load_ok:
                err('could not read config.json: ' + str(config))
                continue

            exact = singbox_exact_rules(config)

            if not exact:
                ok('nothing to convert, every domain rule already matches subdomains')
                continue

            for rule in exact:
                plain(', '.join(rule['domain']) + '  ->  ' + str(rule.get('outbound')))

            warn('these rules will match the names and every subdomain of them')

            if not confirm('config.json will change, sing-box will restart, a backup will be made automatically'):
                continue

            def mutator(config):
                singbox_convert_to_suffix(config)

            run_singbox_change(mutator, 'singbox exact rules converted to suffix rules')

        elif choice == '0':

            return

        else:
            err('no such option')


def menu_capture():
    while True:
        header('capture and analyze traffic')
        menu_item('1', 'record traffic')
        menu_item('2', 'inspect an existing pcap')
        menu_item('0', 'back')

        choice = ask('pick an option> ')

        if choice == '1':
            host = ask('IP of the device whose traffic we are watching> ')
            nets = ask_list('subnets separated by spaces, for example 157.240.0.0/16 31.13.0.0/16> ')
            duration = ask_int('how many seconds to record', get_setting('capture_duration'))
            out_path = ask('where to save (enter for /tmp/mangler_capture.pcap)> ') or '/tmp/mangler_capture.pcap'
            iface = ask('interface (enter for ' + get_setting('capture_iface') + ')> ') or get_setting('capture_iface')

            warn('recording started, reproduce the problem on the device right now')
            capture_ok, path = safe_call(capture_run, host, nets, duration, out_path, iface)

            if not capture_ok:
                err('failed: ' + str(path))
                continue

            ok('saved to ' + path)

            if ask_yes_no('inspect the result right now'):
                analyze_ok, result = safe_call(capture_analyze, path)

                if analyze_ok:
                    plain(json.dumps(result, indent=2))

                    if result['clean']:
                        ok('no RST found, the network looks clean')
                    else:
                        warn('RST found, looks like a real connection reset')
                else:
                    err('could not analyze: ' + str(result))

        elif choice == '2':
            path = ask('path to the pcap file> ')
            analyze_ok, result = safe_call(capture_analyze, path)

            if analyze_ok:
                plain(json.dumps(result, indent=2))
            else:
                err('failed: ' + str(result))

            pause()

        elif choice == '0':

            return

        else:
            err('no such option')


def wizard_quick_fix():
    header('quick fix wizard')

    plain('this wizard repeats the path normally used to fix a broken')
    plain('service: find working IPs, verify them, write them into')
    plain('override and, if needed, set up a route.')
    plain('')

    if not confirm('start'):

        return

    domains = choose_domains('who are we fixing')

    if not domains:

        return

    quick = ask_yes_no('quick scan mode', default=True)
    rounds = ask_int('how many TLS rounds', get_setting('tls_rounds'))

    info('scanning domains, hold on')
    scan_ok, result = safe_call(full_scan, domains, quick, rounds, False)

    if not scan_ok:
        err('scan failed: ' + str(result))

        return

    report, scores = result

    broken_domains = []
    for domain in domains:
        candidates = report.get(domain, {}).get('full', [])
        plain(domain)

        if candidates:
            for ip in candidates:
                ok('  ' + ip)
        else:
            err('  no working IP found')
            broken_domains.append(domain)

    if broken_domains:
        warn('domains with no working IP: ' + ', '.join(broken_domains))
        warn('these will likely need to go through proxy in sing-box, override will not help here')

    fixable = [d for d in domains if report.get(d, {}).get('full')]

    if not fixable:
        warn('nothing to write into override, the wizard stops here')

        return

    if not ask_yes_no('write the found IPs into pihole override for every matching domain'):

        return

    for domain in fixable:
        candidates = report[domain]['full']
        registry_entry = get_domain(domain) or {}
        sticky = registry_entry.get('sticky', domain in STICKY_HINTS)

        apply_ok, apply_result = safe_call(pihole_set_domain_ips, domain, candidates, sticky)

        if apply_ok:
            set_domain(domain, {'sticky': sticky, 'last_ips': candidates})
            sticky_text = ' (one IP, sticky)' if sticky else ' (' + str(len(candidates)) + ' IPs)'
            ok(domain + ' -> override applied' + sticky_text)
            log_event('wizard applied override for ' + domain)
        else:
            err(domain + ' -> failed: ' + str(apply_result))

    if broken_domains and ask_yes_no('also set a route through proxy in sing-box for the broken domains'):
        block_quic = ask_yes_no('block QUIC for them too while at it')

        def mutator(config):
            singbox_set_outbound(config, broken_domains, 'proxy', block_quic)

        apply_ok, apply_result = safe_call(singbox_apply_change, mutator)

        if apply_ok:
            valid, output, backup_path, broken_path = apply_result

            if valid:
                ok('proxy route applied for: ' + ', '.join(broken_domains))
                log_event('wizard set up proxy for ' + ','.join(broken_domains))
            else:
                err('the change failed (check or startup), rolled back to the backup')
                plain(output)
        else:
            err('failed: ' + str(apply_result))

    plain('')
    ok('wizard finished, now go check the service on the device')
    warn('if it still does not work, check the capture/analyze section or zapret debug')
    pause()


def menu_audit():
    header('audit')

    info('checking the registry against pihole, zapret and sing-box')
    issues = audit()

    if not issues:
        ok('no inconsistencies found')
    else:
        for issue in issues:
            warn(issue)

    pause()


def main_menu_options():

    return [
        ('1', 'status', 'current state of the whole system', menu_status),
        ('2', 'domain registry', 'the list of domains you track', menu_domains),
        ('3', 'scan domains', 'find working IPs across many resolvers', menu_scan),
        ('4', 'pihole override', 'safely write IPs into Pi-hole', menu_override),
        ('5', 'zapret / nfqws', 'DPI bypass, hostlist, debug mode', menu_zapret),
        ('6', 'sing-box routes', 'which way a domain traffic goes', menu_singbox),
        ('7', 'capture and analyze', 'record and inspect traffic', menu_capture),
        ('8', 'wizard', 'does the whole thing itself, step by step', wizard_quick_fix),
        ('9', 'audit', 'check the registry against what is actually configured', menu_audit),
        ('10', 'settings', 'threads, timeouts, interface', menu_settings),
        ('11', 'history', 'a log of every action taken here', menu_history),
        ('12', 'help', 'what is actually going on here', menu_help)
    ]


def usage():
    header('usage')
    plain(run_hint() + '          open the interactive menu')
    plain(run_hint('--help') + '   show this text')
    plain('')
    muted('everything else happens inside the menu, the state lives in ' + STATE_PATH)


def main():

    if '--help' in sys.argv[1:] or '-h' in sys.argv[1:]:
        usage()

        return

    require_root()
    prepare_terminal()
    check_dependencies()
    banner()
    main_loop(main_menu_options(), lambda exc: log_event('error in a section: ' + str(exc)))


if __name__ == '__main__':
    main()
