#!/usr/bin/env python3
"""生成 Ruleset/AdGuardAd.list（AdGuard 去广告规则），由 .github/workflows/update_mobile_ad.yml 每日运行。

来源：AdGuard 官方过滤器说明页（https://adguard.com/kb/zh-CN/general/ad-filtering/adguard-filters/）
对应的官方规则仓库 AdguardTeam/AdguardFilters 与 AdguardTeam/FiltersRegistry：
  - 移动广告过滤器：MobileFilter/sections/adservers.txt
  - 中文过滤器：ChineseFilter/sections/adservers.txt、adservers_firstparty.txt
  - 基础过滤器：BaseFilter/sections/adservers.txt、adservers_firstparty.txt
  - 防跟踪保护过滤器：SpywareFilter/sections/mobile.txt、tracking_servers.txt
  - DNS 过滤器：filters/filter_15_DnsFilter/filter.txt（用于校验 DNS 级安全性与允许列表）

做法：
  1. 仅提取纯域名拦截规则（||domain^），跳过浏览器 CSS 隐藏、URL 路径和修饰符受限规则
  2. 以 AdGuard DNS 过滤器为安全基线：只保留已被 DNS 过滤器收录、且不触及 DNS 允许列表（@@）
     及其父级后缀的域名（Clash DOMAIN-SUFFIX 不支持 @@ 例外，父级后缀会误吞允许列表子域）
  3. 剔除两份 ini 里其他去广告清单（含 BanAD、YouTubeAd、BanProgramAD、Dongqiudi、Reject、MobileAd）
     已覆盖或会被吞并子域的条目
  4. 剔除与两份 ini 里直连 / 代理分组明确点名的域名冲突的条目；主站下明确标识的广告 / 统计子域
     按两份 ini 既定的“广告规则优先于分流规则”顺序保留（例如 taobao/alipay/amazon 广告或日志子域）
  5. 剔除 scripts/mobilead_veto.txt 里人工排除的功能性域名（同时避免后缀规则吞并被排除的子域）
  6. 使用 ICANN 公共后缀区分独立广告商根域名与一方/云服务子域名：非独立广告商的子域名必须
     在子域名标签中明确体现广告 / 统计用途

用法：
  python3 scripts/build_adguardad.py            生成；规则有变化才改写 Ruleset/AdGuardAd.list
  python3 scripts/build_adguardad.py --check    只报告与现有清单的差异，不写文件
"""
import argparse
import collections
import datetime
import fnmatch
import os
import re
import sys
import tempfile
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_mobilead as bm

OUTPUT = 'Ruleset/AdGuardAd.list'
ADGUARD_FILTERS_REPO = 'AdguardTeam/AdguardFilters'
ADGUARD_REGISTRY_REPO = 'AdguardTeam/FiltersRegistry'
DNS_FILTER_PATH = 'filters/filter_15_DnsFilter/filter.txt'

SECTIONS = collections.OrderedDict([
    ('mobile_ad', (ADGUARD_FILTERS_REPO, 'MobileFilter/sections/adservers.txt', 'master')),
    ('cn_ad', (ADGUARD_FILTERS_REPO, 'ChineseFilter/sections/adservers.txt', 'master')),
    ('cn_ad1p', (ADGUARD_FILTERS_REPO, 'ChineseFilter/sections/adservers_firstparty.txt', 'master')),
    ('base_ad', (ADGUARD_FILTERS_REPO, 'BaseFilter/sections/adservers.txt', 'master')),
    ('base_ad1p', (ADGUARD_FILTERS_REPO, 'BaseFilter/sections/adservers_firstparty.txt', 'master')),
    ('spy_mob', (ADGUARD_FILTERS_REPO, 'SpywareFilter/sections/mobile.txt', 'master')),
    ('spy_3p', (ADGUARD_FILTERS_REPO, 'SpywareFilter/sections/tracking_servers.txt', 'master')),
])

# 上游规则数低于下限说明抓到了错误页或截断内容：直接报错，不写出残缺清单
MIN_SECTION_RULES = {
    'mobile_ad': 400,
    'cn_ad': 40,
    'cn_ad1p': 5,
    'base_ad': 300,
    'base_ad1p': 100,
    'spy_mob': 500,
    'spy_3p': 700,
}
MIN_DNS_BLOCK_RULES = 100000
MIN_DNS_ALLOW_RULES = 100
MAX_CHANGE_RATIO = 0.25

PURE_BLOCK_RE = re.compile(r'^\|\|([a-z0-9_.-]+)\^\|?$')
ALLOW_RULE_RE = re.compile(r'^@@(\|{1,2})([a-z0-9_.*-]+)\^\|?$')
ALLOW_SUFFIX_SUBSTR_RE = re.compile(r'^@@([a-z0-9_.*-]+)\^\|?$')
# 仅豁免已人工确认的纯 URL 路径正则允许规则；上游若新增未知 @@/.../ 正则则报错告警，防止漏掉域名正则允许规则
KNOWN_URL_ALLOW_REGEXES = {
    r'@@/\.(gif|jpe?g|png|webp)#(\/?.+)?(\/(ad)s?\/|\/ad-)/',
}


def parse_adguard_blocks(text):
    """提取 AdGuard 纯域名拦截规则（||domain^），返回规范化域名集合。"""
    domains = set()
    for line in text.splitlines():
        s = line.strip().lower()
        if not s or s.startswith('!'):
            continue
        m = PURE_BLOCK_RE.match(s)
        if m:
            d = bm.norm(m.group(1))
            if d:
                domains.add(d)
    return domains


def parse_dns_filter(text):
    """解析 AdGuard DNS 过滤器，返回 (block_domains, allow_suffix, allow_exact, allow_wildcards, allow_regex_count, unrecognized_allows)。"""
    blocks = set()
    allow_suffix, allow_exact, allow_wildcards = set(), set(), []
    allow_regex_count, unrecognized_allows = 0, []
    for line in text.splitlines():
        s = line.strip().lower()
        if not s or s.startswith('!'):
            continue
        m = PURE_BLOCK_RE.match(s)
        if m:
            d = bm.norm(m.group(1))
            if d:
                blocks.add(d)
            continue
        if not s.startswith('@@'):
            continue
        if s in KNOWN_URL_ALLOW_REGEXES:
            allow_regex_count += 1
            continue
        m = ALLOW_RULE_RE.match(s)
        if m:
            prefix, raw = m.group(1), m.group(2).strip('.')
            if '*' in raw:
                allow_wildcards.append(raw)
            else:
                d = bm.norm(raw)
                if d:
                    (allow_suffix if prefix == '||' else allow_exact).add(d)
                else:
                    unrecognized_allows.append(s)
            continue
        # 无前缀 | / || 的后缀子串允许规则，例如 @@-ds.metric.gstatic.com^|，等价于通配符 *-ds.metric.gstatic.com
        m = ALLOW_SUFFIX_SUBSTR_RE.match(s)
        if m:
            raw = m.group(1)
            allow_wildcards.append(raw if raw.startswith('*') else '*' + raw)
            continue
        unrecognized_allows.append(s)
    return blocks, allow_suffix, allow_exact, allow_wildcards, allow_regex_count, unrecognized_allows


def build_allow_ancestors(allow_suffix, allow_exact):
    """收集所有精确/后缀允许列表条目的父级后缀；这些后缀不可整域拦截，否则会吞掉允许列表子域。"""
    ancestors = set()
    for d in allow_suffix | allow_exact:
        ancestors.update(bm.parents(d))
    return ancestors


def wildcard_intersects_suffix(d, pat):
    """判断通配符允许规则 pat（匹配 pat 或 *.pat）与 Clash DOMAIN-SUFFIX,d（匹配 d 或 *.d）是否存在交集。"""
    if fnmatch.fnmatchcase(d, pat) or fnmatch.fnmatchcase(d, '*.' + pat):
        return True
    # pat = p_0 * p_1 * ... * p_k（含至少一个 *）：存在某域名 <prefix>.<d> 匹配 pat（或 *.pat）
    # 当且仅当 "." + d 与最终固定字面尾段 p_k 互为后缀关系（如 clk*.tradedoubler.com 与 .analytics.tradedoubler.com）
    tail = pat.rsplit('*', 1)[1]
    if not tail:
        return True
    dot_d = '.' + d
    return dot_d.endswith(tail) or tail.endswith(dot_d)


def is_allowlisted(d, allow_suffix, allow_exact, allow_wildcards, allow_ancestors):
    if d in allow_exact or d in allow_suffix or d in allow_ancestors:
        return True
    if any(p in allow_suffix for p in bm.parents(d)):
        return True
    for pat in allow_wildcards:
        if wildcard_intersects_suffix(d, pat):
            return True
    return False


def generate(repo, cache_dir, report):
    psl_text = bm.fetch_text(bm.PSL_REPO, bm.PSL_PATH, bm.PSL_REF, cache_dir)
    psl_all = bm.PSL(psl_text, icann_only=False)
    psl_icann = bm.PSL(psl_text, icann_only=True)

    # 1. 抓取 AdGuard 官方精选小节
    raw_domains = set()
    for name, (src_repo, path, ref) in SECTIONS.items():
        doms = parse_adguard_blocks(bm.fetch_text(src_repo, path, ref, cache_dir))
        if len(doms) < MIN_SECTION_RULES[name]:
            raise RuntimeError('上游 %s 只解析出 %d 条规则（下限 %d），可能抓到了异常内容'
                               % (path, len(doms), MIN_SECTION_RULES[name]))
        report['来源 ' + name] = len(doms)
        raw_domains |= doms
    report['精选小节合并去重'] = len(raw_domains)

    # 2. 用 AdGuard DNS 过滤器做 DNS 级安全校验并遵循其允许列表
    dns_text = bm.fetch_text(ADGUARD_REGISTRY_REPO, DNS_FILTER_PATH, 'master', cache_dir)
    dns_blocks, allow_suffix, allow_exact, allow_wildcards, allow_regex_count, unrecognized_allows = parse_dns_filter(dns_text)
    if len(dns_blocks) < MIN_DNS_BLOCK_RULES:
        raise RuntimeError('上游 %s 只解析出 %d 条规则（下限 %d），可能抓到了异常内容'
                           % (DNS_FILTER_PATH, len(dns_blocks), MIN_DNS_BLOCK_RULES))
    allow_total = len(allow_suffix) + len(allow_exact) + len(allow_wildcards)
    if allow_total < MIN_DNS_ALLOW_RULES:
        raise RuntimeError('上游 %s 只解析出 %d 条允许列表规则（下限 %d），可能抓到了异常内容'
                           % (DNS_FILTER_PATH, allow_total, MIN_DNS_ALLOW_RULES))
    if unrecognized_allows:
        raise RuntimeError('上游 %s 出现 %d 条未识别的允许列表语法，需人工核查：%s'
                           % (DNS_FILTER_PATH, len(unrecognized_allows), unrecognized_allows[:5]))
    report['DNS 过滤器基线规则数'] = len(dns_blocks)
    report['DNS 允许列表规则数'] = allow_total
    report['DNS 允许列表正则跳过数'] = allow_regex_count
    allow_ancestors = build_allow_ancestors(allow_suffix, allow_exact)

    kept = {
        d for d in raw_domains
        if (d in dns_blocks or any(p in dns_blocks for p in bm.parents(d)))
        and not is_allowlisted(d, allow_suffix, allow_exact, allow_wildcards, allow_ancestors)
    }
    report['DNS 安全与允许列表校验后'] = len(kept)

    # 3. 公共后缀本身不可封（使用完整 PSL，避免误封 cloudfront.net / googleapis.com 等）；子域名并入上级后缀
    kept = {d for d in kept if psl_all.registrable(d) is not None}
    kept = {d for d in kept if not any(p in kept for p in bm.parents(d))}
    report['并入上级后缀后'] = len(kept)

    # 4. 剔除两份 ini 里所有其他去广告清单（含 MobileAd.list）已覆盖或会吞并子域的条目
    covered, covered_kw, routed = bm.load_ini_rules(repo, cache_dir, report, skip_outputs={OUTPUT})
    child_under_covered = {}
    for k in covered:
        for p in bm.parents(k):
            child_under_covered.setdefault(p, k)

    def covering_rule(d):
        if d in covered:
            return covered[d]
        for p in bm.parents(d):
            if covered.get(p) == 'suffix':
                return p
        return next((k for k, _ in covered_kw if k in d), None)

    kept = {d for d in kept if not covering_rule(d) and d not in child_under_covered}
    report['其他去广告规则未覆盖'] = len(kept)

    # 5. 剔除与直连 / 代理分组明确点名的域名冲突的条目
    child_under_routed = {}
    for k in routed:
        for p in bm.parents(k):
            child_under_routed.setdefault(p, k)

    kept = {d for d in kept if d not in routed and d not in child_under_routed}
    report['与分流规则无冲突'] = len(kept)

    # 6. 共享人工排除表（推送、客服、投屏、风控支付、正常站点、特意直连的服务；同时防止后缀规则吞并被排除子域）
    veto_exact, veto_tree = bm.load_veto(repo)
    veto_ancestors = {p for d in (veto_exact | veto_tree) for p in bm.parents(d)}
    kept = {
        d for d in kept
        if d not in veto_exact
        and d not in veto_ancestors
        and not any(p in veto_tree for p in [d] + bm.parents(d))
    }
    report['人工排除后'] = len(kept)

    # 7. 使用 ICANN PSL 区分独立广告商根域名与一方/云服务子域名，防止非广告云端端点漏入
    registrable = {d: (psl_icann.registrable(d) or d) for d in kept}
    vendors = {r for d, r in registrable.items() if d == r}
    kept = {d for d in kept if registrable[d] in vendors or bm.is_ad_label(bm.subdomain_of(registrable[d], d))}
    report['一方及云子域名点明用途'] = len(kept)

    lines = ['DOMAIN-SUFFIX,%s' % d for d in kept]
    lines.sort(key=lambda line: tuple(reversed(line.split(',', 1)[1].split('.'))))
    return lines


def header(today):
    return [
        '# 内容：整理自 AdGuard 官方过滤器（移动广告、中文、基础、防跟踪保护）的纯域名去广告与反追踪规则',
        '# 来源说明：https://adguard.com/kb/zh-CN/general/ad-filtering/adguard-filters/',
        '# 由 GitHub Actions 每日自动生成：以 AdGuard DNS 过滤器（filter_15_DnsFilter）校验 DNS 级安全性并遵循其允许列表',
        '# 仅收录可安全转换为 DOMAIN-SUFFIX 的规则（已跳过浏览器 CSS/URL 路径规则、其余去广告清单已覆盖项、分流冲突项及人工排除项）',
        '# 按两份 ini 既有顺序，主站下明确标识的广告/统计子域优先于下游直连/代理分流规则命中',
        '# 仅含 DOMAIN-SUFFIX 规则；引用时请指定 🛑 广告拦截（默认 REJECT）',
        '# 最近更新：%s；生成脚本 scripts/build_adguardad.py，共享人工排除项 %s' % (today, bm.VETO_FILE),
    ]


def main():
    parser = argparse.ArgumentParser(description='生成 AdGuard 去广告规则 Ruleset/AdGuardAd.list')
    parser.add_argument('--repo', default='.', help='仓库根目录（默认当前目录）')
    parser.add_argument('--cache-dir', default=os.path.join(tempfile.gettempdir(), 'mobilead-cache'),
                        help='上游文件的缓存目录')
    parser.add_argument('--check', action='store_true', help='只报告与现有清单的差异，不写文件')
    args = parser.parse_args()
    repo = os.path.abspath(args.repo)
    out_path = os.path.join(repo, OUTPUT)

    report = collections.OrderedDict()
    lines = generate(repo, args.cache_dir, report)
    bm.validate(lines)
    for name, count in report.items():
        print('  %-26s %7d' % (name, count))

    current = []
    if os.path.exists(out_path):
        current = [line for line in bm.read_text(out_path).splitlines() if line and not line.startswith('#')]
    added, removed = sorted(set(lines) - set(current)), sorted(set(current) - set(lines))
    print('现有 %d 条 -> 新 %d 条：新增 %d，删除 %d' % (len(current), len(lines), len(added), len(removed)))
    if not added and not removed:
        print('规则无变化')
        return 0
    for line in added[:10]:
        print('  + ' + line)
    for line in removed[:10]:
        print('  - ' + line)
    if args.check:
        return 0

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
