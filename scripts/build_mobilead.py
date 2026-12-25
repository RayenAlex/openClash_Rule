#!/usr/bin/env python3
"""生成 Ruleset/MobileAd.list（手机端去广告规则），由 .github/workflows/update_mobile_ad.yml 每日运行。

做法：交叉比对几个公开规则源，只保留同时被两个及以上"谱系"收录的域名。
互相拷贝的清单算同一个谱系：
  eco      217heidai adblockfilters（Clash lite）+ 秋风 AWAvenue（217heidai 的上游）
  antiad   anti-AD
  geosite  v2fly domain-list-community 的 category-ads-all
  sr       Johnshall Shadowrocket-ADBlock-Rules-Forever 的手工 reject 列表
之后依次剔除：
  1. 两份 ini 里其他去广告清单（ACL4SSR BanAD / BanProgramAD、Dongqiudi.list、Reject.list）已覆盖的域名
  2. 会把现有规则刻意只封某个子域名的条目一并吞掉的上层后缀
  3. 与两份 ini 里直连 / 代理分组明确点名的域名冲突的条目
  4. scripts/mobilead_veto.txt 里人工排除的功能性域名
  5. 名称里看不出广告 / 统计用途的一方子域名

用法：
  python3 scripts/build_mobilead.py            生成；规则有变化才改写 Ruleset/MobileAd.list
  python3 scripts/build_mobilead.py --check    只报告与现有清单的差异，不写文件
设置 GITHUB_TOKEN 时走 GitHub API（稳定、限额高）；不设置时走 raw.githubusercontent.com，失败后再试 API。
本机运行建议先 export GITHUB_TOKEN=$(gh auth token)。
"""
import argparse
import collections
import datetime
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

MIN_VOTES = 2  # 至少被几个谱系同时收录

OUTPUT = 'Ruleset/MobileAd.list'
# 下游自动生成清单也不计入"已覆盖"，避免与 MobileAd.list 形成循环依赖
SKIP_OUTPUTS = {OUTPUT, 'Ruleset/AdGuardAd.list'}
SELF_REPO = 'RayenAlex/openClash_Rule'
SELF_BRANCH = 'master'
VETO_FILE = 'scripts/mobilead_veto.txt'
INI_NAMES = ('full_fix.ini', 'full_mini.ini')
# 🍃 应用净化 与 🛑 广告拦截 在两份 ini 里都默认 REJECT
REJECT_GROUPS = {'🍃 应用净化', '🛑 广告拦截'}

SOURCES = collections.OrderedDict([
    ('eco', [
        ('heidai', 'clash', '217heidai/adblockfilters', 'rules/adblockclashlite.list', 'main'),
        ('awavenue', 'geosite-syntax', 'TG-Twilight/AWAvenue-Ads-Rule',
         'Filters/AWAvenue-Ads-Rule-Geosite.txt', 'main'),
    ]),
    ('antiad', [
        ('antiad', 'plain', 'privacy-protection-tools/anti-AD', 'anti-ad-domains.txt', 'master'),
    ]),
    ('geosite', [
        ('geosite', 'geosite', 'v2fly/domain-list-community', 'data/category-ads-all', 'master'),
    ]),
    ('sr', [
        ('sr', 'plain', 'Johnshall/Shadowrocket-ADBlock-Rules-Forever', 'factory/manual_reject.txt', 'build'),
    ]),
])

# 上游规则数低于下限，说明抓到的不是正常内容（错误页、被截断）：直接报错，不写出一份残缺的清单
MIN_SOURCE_RULES = {'heidai': 3000, 'awavenue': 300, 'antiad': 50000, 'geosite': 500, 'sr': 100}
# 与现有清单相比，单次新增或删除超过这个比例视为上游异常：保留旧清单并报错
MAX_CHANGE_RATIO = 0.25

GEOSITE_REPO = 'v2fly/domain-list-community'
GEOSITE_ROOT = 'category-ads-all'
PSL_REPO, PSL_PATH, PSL_REF = 'publicsuffix/list', 'public_suffix_list.dat', 'main'

RAW_URL = 'https://raw.githubusercontent.com/%s/%s/%s'
API_URL = 'https://api.github.com/repos/%s/contents/%s?ref=%s'
RAW_RULESET_RE = re.compile(r'https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)')


# ---------------------------------------------------------------- fetching

def fetch_text(repo, path, ref, cache_dir):
    """取 repo/path@ref 的文本；同一 cache_dir 下只抓一次。抓取失败一律抛异常，绝不返回空内容。"""
    cache_key = '%s__%s@%s' % (repo.replace('/', '_'), path.replace('/', '_'), ref)
    cache_file = os.path.join(cache_dir, cache_key)
    if os.path.exists(cache_file) and os.path.getsize(cache_file) > 0:
        with open(cache_file, encoding='utf-8') as f:
            return f.read()

    quoted = urllib.parse.quote(path, safe='/')
    api_url, raw_url = API_URL % (repo, quoted, ref), RAW_URL % (repo, ref, quoted)
    reason, delay = None, None
    for attempt in range(1, 7):
        headers = {'User-Agent': 'openClash_Rule build_mobilead'}
        if os.environ.get('GITHUB_TOKEN'):
            url = api_url
            headers['Authorization'] = 'Bearer %s' % os.environ['GITHUB_TOKEN']
            headers['Accept'] = 'application/vnd.github.raw'
        elif attempt % 2 == 0:
            # raw 地址偶尔返回 503 / 429：隔一次换走不带鉴权的 API（每小时只有 60 次限额，只作备用）
            url = api_url
            headers['Accept'] = 'application/vnd.github.raw'
        else:
            url = raw_url
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as resp:
                text = resp.read().decode('utf-8', 'replace')
            if not text.strip():
                raise OSError('空响应')
            os.makedirs(cache_dir, exist_ok=True)
            with open(cache_file, 'w', encoding='utf-8') as f:
                f.write(text)
            return text
        except urllib.error.HTTPError as e:
            reason = 'HTTP %s %s' % (e.code, url.split('/')[2])
            if e.code == 404:
                break  # 路径确实不存在，重试没有意义
            delay = e.headers.get('Retry-After')
        except OSError as e:
            reason = str(e)
        time.sleep(min(float(delay), 60) if delay and delay.isdigit() else min(3 * attempt, 20))
    raise RuntimeError('抓取失败：%s/%s@%s（%s）' % (repo, path, ref, reason))


def read_text(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


# ---------------------------------------------------------------- domain helpers

LABEL = r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?'
DOMAIN_BODY = r'(?:%s\.){1,}(?:xn--[a-z0-9-]{2,}|[a-z]{2,})' % LABEL
DOMAIN_RE = re.compile('^%s$' % DOMAIN_BODY)
RULE_RE = re.compile(r'^(?:DOMAIN|DOMAIN-SUFFIX),%s$' % DOMAIN_BODY)


def norm(domain):
    d = domain.strip().lower().strip('.')
    d = re.sub(r'^\*\.?', '', d)
    return d if DOMAIN_RE.match(d) and len(d) <= 253 else None


def parents(d):
    labels = d.split('.')
    return ['.'.join(labels[i:]) for i in range(1, len(labels))]


def is_suffix(modes):
    return 'suffix' in modes.values()


def subdomain_of(registrable, d):
    return d[:-len(registrable) - 1] if d.endswith('.' + registrable) else ''


class PSL(object):
    """publicsuffix.org 的公共后缀列表，用来判断一个域名是不是可注册域名。"""

    def __init__(self, text, icann_only=False):
        if icann_only:
            text = text.split('===BEGIN PRIVATE DOMAINS===', 1)[0]
        self.rules, self.exceptions = {}, {}
        for line in text.splitlines():
            line = line.split('//', 1)[0].strip().lower()
            if line:
                target = self.exceptions if line.startswith('!') else self.rules
                target[line.lstrip('!')] = len(line.lstrip('!').split('.'))

    @staticmethod
    def _longest(table, d):
        labels, best = d.split('.'), None
        for i in range(len(labels)):
            rule = '.'.join(labels[i:])
            if rule in table and (best is None or table[rule] > table[best]):
                best = rule
            if i > 0 and '*.' + rule in table and (best is None or table['*.' + rule] > table[best]):
                best = '*.' + rule
        return best

    def public_suffix(self, d):
        exception = self._longest(self.exceptions, d)
        if exception:
            return '.'.join(exception.split('.')[1:])
        return self._longest(self.rules, d) or d.split('.')[-1]

    def registrable(self, d):
        ps = self.public_suffix(d)
        return None if d == ps else '.'.join(d.split('.')[-(len(ps.split('.')) + 1):])


# ---------------------------------------------------------------- parsers

def parse_clash(text):
    """DOMAIN -> 'exact'，DOMAIN-SUFFIX -> 'suffix'；KEYWORD / IP-CIDR 等不在收录范围。"""
    rules = {}
    for line in text.splitlines():
        line = line.strip().lstrip('\ufeff')
        if not line or line[0] in '#;' or line.startswith('['):
            continue
        parts = [p.strip() for p in line.split(',')]
        mode = {'DOMAIN': 'exact', 'DOMAIN-SUFFIX': 'suffix'}.get(parts[0])
        if mode and len(parts) > 1:
            d = norm(parts[1])
            if d:
                rules.setdefault(d, mode)
                if mode == 'suffix':
                    rules[d] = mode
    return rules


def parse_keywords(text):
    return [p[1].strip().lower() for p in (line.strip().split(',') for line in text.splitlines())
            if len(p) > 1 and p[0] == 'DOMAIN-KEYWORD']


def parse_plain(text):
    """每行一个域名，按后缀匹配。"""
    rules = {}
    for line in text.splitlines():
        line = line.strip().lstrip('\ufeff')
        if not line or line[0] in '#;!':
            continue
        d = norm(line.split()[0])
        if d:
            rules[d] = 'suffix'
    return rules


def parse_geosite_syntax(text):
    """geosite 文本：裸域名是后缀匹配，full:开头是精确主机名。"""
    rules = {}
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        typ, _, value = line.partition(':')
        if typ not in ('include', 'domain', 'full', 'keyword', 'regexp'):
            typ, value = 'domain', typ
        fields = value.split()
        if typ not in ('domain', 'full') or not fields:
            continue
        d = norm(fields[0])
        if d:
            rules.setdefault(d, 'suffix' if typ == 'domain' else 'exact')
            if typ == 'domain':
                rules[d] = 'suffix'
    return rules


def parse_geosite(cache_dir):
    """按官方编译器的语义展开 category-ads-all：include:x @ads 只带入 x 里带该属性的条目。"""
    cache = {}

    def load(name):
        if name not in cache:
            direct, includes = [], []
            for raw in fetch_text(GEOSITE_REPO, 'data/' + name, 'master', cache_dir).splitlines():
                line = raw.split('#', 1)[0].strip()
                if not line:
                    continue
                typ, _, value = line.partition(':')
                if typ not in ('include', 'domain', 'full', 'keyword', 'regexp'):
                    typ, value = 'domain', typ
                fields = value.split()
                if not fields:
                    continue
                if typ == 'include':
                    must = {p[1:].lower() for p in fields[1:] if p.startswith('@') and not p.startswith('@-')}
                    ban = {p[2:].lower() for p in fields[1:] if p.startswith('@-')}
                    includes.append((fields[0].lower(), frozenset(must), frozenset(ban)))
                elif typ in ('domain', 'full'):
                    attrs = frozenset(p[1:].lower() for p in fields[1:] if p.startswith('@'))
                    direct.append((typ, fields[0].lower(), attrs))
            cache[name] = (direct, includes)
        return cache[name]

    def matches(attrs, must, ban):
        if not attrs:
            return not must
        return attrs >= must and not (attrs & ban)

    def resolve(name, stack=()):
        if name in stack:
            raise RuntimeError('geosite 循环引用：%s' % name)
        direct, includes = load(name)
        entries = {}
        for typ, value, attrs in direct:
            entries[(typ, value)] = attrs
        for target, must, ban in includes:
            for key, attrs in resolve(target, stack + (name,)).items():
                if (not must and not ban) or matches(attrs, must, ban):
                    entries[key] = attrs
        return entries

    return parse_geosite_syntax('\n'.join('%s:%s' % key for key in resolve(GEOSITE_ROOT)))


def load_source(cache_dir, name, kind, repo, path, ref):
    if kind == 'geosite':
        return parse_geosite(cache_dir)
    parser = {'clash': parse_clash, 'plain': parse_plain, 'geosite-syntax': parse_geosite_syntax}[kind]
    return parser(fetch_text(repo, path, ref, cache_dir))


# ---------------------------------------------------------------- ini references

def parse_ini(path):
    """每条 ruleset= 行 -> (策略组, 类型, 目标)。类型为 inline（[]规则）、local（仓库内文件）或 remote。"""
    refs = []
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line.startswith('ruleset='):
            continue
        group, _, target = line[len('ruleset='):].partition(',')
        if target.startswith('[]'):
            refs.append((group, 'inline', target[2:]))
            continue
        m = RAW_RULESET_RE.match(target)
        if m:  # remote -> (仓库, 分支, 路径)
            refs.append((group, 'remote', (m.group(1), m.group(2), re.sub(r'/+', '/', m.group(3)))))
        else:
            refs.append((group, 'local', os.path.normpath(target)))
    return refs


def is_output(kind, value, skip_outputs=None):
    targets = SKIP_OUTPUTS if skip_outputs is None else skip_outputs
    if kind in ('inline', 'local'):
        return value in targets
    return (
        kind == 'remote'
        and value[0].lower() == SELF_REPO.lower()
        and value[1] == SELF_BRANCH
        and value[2].lstrip('/') in targets
    )


def ref_key(kind, value):
    return value if kind in ('inline', 'remote') else os.path.normpath(value)


def ref_text(repo, cache_dir, kind, value):
    if kind == 'inline':
        return value
    if kind == 'local':
        return read_text(os.path.join(repo, value))
    # 仅对本仓库 master 分支的规范相对路径直接读本地工作区，保证本地测试和同一次 CI 流水线始终看到最新内容
    if value[0].lower() == SELF_REPO.lower() and value[1] == SELF_BRANCH:
        repo_real = os.path.realpath(repo)
        rel = value[2].lstrip('/')
        local_path = os.path.realpath(os.path.join(repo_real, rel))
        if os.path.commonpath([repo_real, local_path]) != repo_real:
            raise RuntimeError('非法仓库路径：%s' % value[2])
        return read_text(local_path)
    return fetch_text(value[0], value[2], value[1], cache_dir)


def load_ini_rules(repo, cache_dir, report, skip_outputs=None):
    """两份 ini 引用的全部规则：去广告清单并进 covered，直连 / 代理分组的并进 routed。"""
    covered, covered_kw, routed, seen = {}, [], {}, set()
    for ini in INI_NAMES:
        for group, kind, value in parse_ini(os.path.join(repo, ini)):
            if is_output(kind, value, skip_outputs):  # 清单自己（及指定跳过项）不算"已覆盖"
                continue
            key = ref_key(kind, value)
            if key in seen:
                continue
            seen.add(key)
            text = ref_text(repo, cache_dir, kind, value)
            rules = parse_clash(text)
            if group in REJECT_GROUPS:
                label = os.path.basename(value) if kind == 'local' else value if kind == 'inline' else value[2]
                if not rules and not parse_keywords(text):
                    raise RuntimeError('去广告清单 %s 没有解析出任何规则，可能抓到了异常内容' % key)
                for d, mode in rules.items():
                    covered.setdefault(d, mode)
                    if mode == 'suffix':
                        covered[d] = mode
                covered_kw += [(k, label) for k in parse_keywords(text)]
            else:
                for d, mode in rules.items():
                    routed.setdefault(d, mode)
    report['ini 去广告清单规则数'] = len(covered)
    report['ini 分流规则数'] = len(routed)
    return covered, covered_kw, routed


# ---------------------------------------------------------------- curation

# 标签命中这些词说明是功能性域名：即便名字看着像广告 / 统计也不收
VETO_LABELS = {
    'dns', 'httpdns', 'push', 'jpush', 'getui', 'igetui', 'onesignal', 'login', 'signin', 'auth', 'passport',
    'oauth', 'sso', 'token', 'session', 'pay', 'wxpay', 'alipay', 'upgrade', 'update', 'install', 'installer',
    'download', 'drm', 'stun', 'p2p', 'pcdn', 'sdfp', 'mssdk', 'fengkongcloud', 'fengkong', 'risk', 'sec',
    'verify', 'captcha', 'launcher', 'search', 'store', 'grs', 'rms', 'config', 'conf', 'sdkconfig', 'fp',
}

# 一方子域名的名称里出现这些词，才认定它是广告 / 统计域名
AD_PREFIX = re.compile(
    r'^(?:advert\w*|adver\w*|adview\w*|adimg\w*|adcdn\w*|adapi\w*|adshare\w*|adstat\w*|adlog\w*|adsdk\w*|'
    r'adtag\w*|adtrace\w*|adui\w*|adstyle\w*|admob\w*|adcolony\w*|adnxs\w*|adash\w*|adp\w*|adx\w*|ads\w*|'
    r'banner\w*|splash\w*|promo\w*|union\w*|dsp\w*|ssp\w*|rtb\w*|p4p\w*|guanggao\w*|yingxiao\w*|tuiguang\w*|'
    r'mobads\w*|pangolin\w*|gdt\w*|csj\w*|ecpm\w*|sponsor\w*|'
    r'stat\w*|analytic\w*|track\w*|tracer\w*|report\w*|beacon\w*|monitor\w*|metric\w*|collect\w*|telemetry\w*|'
    r'count\w*|tongji\w*|apm\w*|crash\w*|sentry\w*|sdata\w*|umeng\w*|cnzz\w*|marketing\w*|somni\w*)$'
)
AD_EXACT = {'ad', 'ads', 'adx', 'adn', 'adv', 'ssp'}
# 只是开头像广告关键词的普通单词
AD_STOP = {
    'adobe', 'admin', 'administrator', 'address', 'adjust', 'adjustment', 'adapter', 'adventure', 'adult',
    'adopt', 'adblock', 'adblocker', 'adguard', 'advice', 'advise', 'advocate', 'admission', 'admit', 'adjacent',
    'adjective', 'advanced', 'advance', 'advantage', 'adverb', 'adverse', 'advisory', 'adviser', 'unionpay',
    'prometheus', 'collection', 'collections', 'country', 'countries', 'county', 'countdown', 'tracks',
}
GG_LABEL = re.compile(r'^(?:gg|gg\d{1,4}|(?:bd|ss|hj|tp|yl)\w?gg)$')
LOG_STOP = {'blog', 'vlog', 'dialog', 'catalog', 'catalogue', 'logo', 'logos', 'logic', 'logistics',
            'logon', 'logout'}

TOKEN_SPLIT = re.compile(r'[-_.]')


def is_ad_token(token):
    if token in AD_STOP or token in VETO_LABELS:
        return False
    if token.startswith(('static', 'status', 'statement', 'station', 'state')):
        return False  # stat 只有在词尾才是"统计"
    if token in AD_EXACT or AD_PREFIX.match(token) or GG_LABEL.match(token):
        return True
    if token == 'log' or token.endswith('log'):
        return token not in LOG_STOP
    return token.startswith('log') and token not in LOG_STOP and not token.startswith('login')


def is_ad_label(sub):
    """一方子域名的名称里是否有哪个标签点明了广告 / 统计用途。"""
    labels = TOKEN_SPLIT.split(sub)
    if any(label in VETO_LABELS for label in labels):
        return False
    return any(is_ad_token(label) for label in labels)


def load_veto(repo):
    """人工排除表：一行一个域名，连同它的子域名一起排除；以 = 开头的行只排除该域名本身。"""
    path = os.path.join(repo, VETO_FILE)
    if not os.path.exists(path):
        raise RuntimeError('缺少人工排除表 %s：没有它，功能性域名会被当成广告写进清单' % VETO_FILE)
    exact, tree = set(), set()
    for line in read_text(path).splitlines():
        d = norm(line.lstrip('='))
        if d:
            (exact if line.startswith('=') else tree).add(d)
    return exact, tree


# ---------------------------------------------------------------- pipeline

def generate(repo, cache_dir, report):
    psl = PSL(fetch_text(PSL_REPO, PSL_PATH, PSL_REF, cache_dir))

    # 1. 各来源投票
    votes = collections.defaultdict(dict)  # 域名 -> {谱系: 'suffix' | 'exact'}
    for lineage, specs in SOURCES.items():
        for name, kind, src_repo, path, ref in specs:
            rules = load_source(cache_dir, name, kind, src_repo, path, ref)
            if len(rules) < MIN_SOURCE_RULES[name]:
                raise RuntimeError('上游 %s 只解析出 %d 条规则（下限 %d），可能抓到了异常内容'
                                   % (path, len(rules), MIN_SOURCE_RULES[name]))
            report['来源 ' + name] = len(rules)
            for d, mode in rules.items():
                prev = votes[d].get(lineage)
                votes[d][lineage] = 'suffix' if 'suffix' in (prev, mode) else 'exact'

    kept = {d: v for d, v in votes.items() if len(v) >= MIN_VOTES}
    report['两个及以上谱系同时收录'] = len(kept)

    # 2. 公共后缀本身不是可封的域名；子域名并入已收录的上级后缀
    kept = {d: v for d, v in kept.items() if psl.registrable(d) is not None}
    kept = {d: v for d, v in kept.items()
            if not any(p in kept and is_suffix(kept[p]) for p in parents(d))}
    report['并入上级后缀后'] = len(kept)

    # 3. 其他去广告清单已覆盖的，以及会把它们刻意只封的子域名一并吞掉的上层后缀
    covered, covered_kw, routed = load_ini_rules(repo, cache_dir, report)
    child_under_covered = {}
    for k in covered:
        for p in parents(k):
            child_under_covered.setdefault(p, k)

    def covering_rule(d):
        if d in covered:
            return covered[d]
        for p in parents(d):
            if covered.get(p) == 'suffix':
                return p
        return next((k for k, _ in covered_kw if k in d), None)

    kept = {d: v for d, v in kept.items() if not covering_rule(d)}
    kept = {d: v for d, v in kept.items() if not (is_suffix(v) and d in child_under_covered)}
    report['其他去广告规则未覆盖'] = len(kept)

    # 4. 与直连 / 代理分组明确点名的域名冲突的
    child_under_routed = {}
    for k in routed:
        for p in parents(k):
            child_under_routed.setdefault(p, k)

    def routing_conflict(d, modes):
        if d in routed:
            return d
        return child_under_routed.get(d) if is_suffix(modes) else None

    kept = {d: v for d, v in kept.items() if not routing_conflict(d, v)}
    report['与分流规则无冲突'] = len(kept)

    # 5. 人工排除的功能性域名（同时防止候选后缀吞并被排除的子域名）
    veto_exact, veto_tree = load_veto(repo)
    veto_ancestors = {p for d in (veto_exact | veto_tree) for p in parents(d)}
    kept = {d: v for d, v in kept.items()
            if d not in veto_exact
            and not any(p in veto_tree for p in [d] + parents(d))
            and not (is_suffix(v) and d in veto_ancestors)}
    report['人工排除后'] = len(kept)

    # 6. 一方子域名必须点明用途；注册域名本身已整域收录的，其子域名视为同一广告商
    registrable = {d: (psl.registrable(d) or d) for d in kept}
    vendors = {r for d, r in registrable.items() if d == r}
    kept = {d: v for d, v in kept.items()
            if registrable[d] in vendors or is_ad_label(subdomain_of(registrable[d], d))}
    report['一方子域名点明用途'] = len(kept)

    lines = ['DOMAIN-SUFFIX,%s' % d if is_suffix(v) else 'DOMAIN,%s' % d for d, v in kept.items()]
    lines.sort(key=lambda line: tuple(reversed(line.split(',', 1)[1].split('.'))))
    return lines


def validate(lines):
    bad = [line for line in lines if not RULE_RE.match(line)]
    if bad:
        raise RuntimeError('出现无法识别的规则行：%s' % bad[:5])
    if len(lines) != len(set(lines)):
        raise RuntimeError('清单里有重复域名')


def header(today):
    return [
        '# 内容：手机端广告 SDK、开屏/信息流/激励视频广告、归因与统计上报域名',
        '# 由 GitHub Actions 每日自动生成：交叉比对 217heidai、秋风 AWAvenue、anti-AD、v2fly geosite(category-ads-all)、Johnshall 手工规则',
        '# 仅收录同时被两个及以上来源收录的域名（AWAvenue 是 217heidai 的上游，合并计票）',
        '# 已剔除其他去广告规则已覆盖的条目、与现有直连/代理规则冲突的条目，以及推送、HTTPDNS、投屏、CDN、风控、支付等功能性域名',
        '# 仅含 DOMAIN / DOMAIN-SUFFIX 规则；引用时请指定 🍃 应用净化（默认 REJECT）',
        '# 最近更新：%s；生成脚本 scripts/build_mobilead.py，人工排除项 %s' % (today, VETO_FILE),
    ]


def main():
    parser = argparse.ArgumentParser(description='生成手机端去广告规则 Ruleset/MobileAd.list')
    parser.add_argument('--repo', default='.', help='仓库根目录（默认当前目录）')
    parser.add_argument('--cache-dir', default=os.path.join(tempfile.gettempdir(), 'mobilead-cache'),
                        help='上游文件的缓存目录')
    parser.add_argument('--check', action='store_true', help='只报告与现有清单的差异，不写文件')
    args = parser.parse_args()
    repo = os.path.abspath(args.repo)
    out_path = os.path.join(repo, OUTPUT)

    report = collections.OrderedDict()
    lines = generate(repo, args.cache_dir, report)
    validate(lines)
    for name, count in report.items():
        print('  %-26s %7d' % (name, count))

    current = []
    if os.path.exists(out_path):
        current = [line for line in read_text(out_path).splitlines() if line and not line.startswith('#')]
    added, removed = sorted(set(lines) - set(current)), sorted(set(current) - set(lines))
    print('现有 %d 条 -> 新 %d 条：新增 %d，删除 %d' % (len(current), len(lines), len(added), len(removed)))
    if not added and not removed:
        print('规则无变化')
        return 0
    if added or removed:
        for line in added[:10]:
            print('  + ' + line)
        for line in removed[:10]:
            print('  - ' + line)
    if args.check:
        return 0

    # 上游异常保护：单次变化太大就保留旧清单，让工作流失败并通知维护者
    if current and (len(added) > MAX_CHANGE_RATIO * len(current) or len(removed) > MAX_CHANGE_RATIO * len(current)):
        print('变化幅度超过 %.0f%%（新增 %d、删除 %d / 现有 %d），已保留旧清单，请检查上游规则源'
              % (MAX_CHANGE_RATIO * 100, len(added), len(removed), len(current)), file=sys.stderr)
        return 1

    today = datetime.datetime.now(ZoneInfo('Asia/Shanghai')).strftime('%Y-%m-%d')
    with open(out_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(header(today) + [''] + lines) + '\n')
    print('已写入 %s（%d 条）' % (OUTPUT, len(lines)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
