#!/bin/bash
# 一键探测 hzdata.coze.site 真实搜索/详情接口，并筛选拉取医疗健康类公共数据表样本
# 双击即可在 macOS 终端运行，结果保存在 data_probe/ 目录

cd "$(dirname "$0")"
mkdir -p data_probe/medical_samples

echo "=================================================="
echo "正在探测真实接口并检索医疗健康类公共数据表..."
echo "=================================================="

python3 - << 'EOF'
import urllib.request
import urllib.parse
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor

BASE = "https://hzdata.coze.site"
OUT_DIR = "data_probe"
SAMPLE_DIR = os.path.join(OUT_DIR, "medical_samples")

def fetch_text(url, timeout=15):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        "Accept": "application/json, text/html, */*"
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace"), resp.status

# 1. 探测首页及 JS 中的真实 API 路径
print("[1/3] 探测网站前端真实 API 路径与单表详情接口...")
api_hints = []
try:
    html, _ = fetch_text(BASE)
    api_hints.extend(re.findall(r'/api/[a-zA-Z0-9_/\-\{\}\$\?=&]+', html))
    js_files = re.findall(r'src="([^"]+\.js[^"]*)"', html)
    for jf in js_files[:5]:
        js_url = jf if jf.startswith("http") else (BASE + ("" if jf.startswith("/") else "/") + jf)
        try:
            js_code, _ = fetch_text(js_url)
            api_hints.extend(re.findall(r'/api/[a-zA-Z0-9_/\-\{\}\$\?=&]+', js_code))
        except Exception:
            pass
except Exception as e:
    print("首页探测提示:", e)

api_hints = sorted(set(api_hints))
print("发现的 API 路径线索:", api_hints[:15])

# 测试单表数据拉取路径（用第1页第一条记录测试）
test_code = "S330000TAB0220210528000532"
test_raw_file = "resources/S330000TAB0220210528000532.json"
detail_endpoints = [
    f"{BASE}/{test_raw_file}",
    f"{BASE}/api/tables/{test_code}",
    f"{BASE}/api/table/{test_code}",
    f"{BASE}/api/tables/{test_code}/data",
    f"{BASE}/api/data/{test_code}",
]
working_detail_pattern = None
for ep in detail_endpoints:
    try:
        txt, st = fetch_text(ep, timeout=10)
        if st == 200 and (txt.strip().startswith("{") or txt.strip().startswith("[")):
            working_detail_pattern = ep.replace(test_code, "{sourceCode}")
            print(f"单表详情接口可用: {ep} (前120字: {txt[:120]})")
            break
    except Exception:
        pass

# 2. 并发扫描目录，快速筛出医疗/医院/卫健/医保/药店相关真实表
print("\n[2/3] 并发检索医疗健康类公共数据表（扫描前 3000 条目录）...")
MED_KW = ["医院", "医疗", "卫健", "卫生健康", "药店", "医保", "门诊", "诊所", "医师", "护士", "疫苗", "疾控", "急救"]

def fetch_page(page):
    u = f"{BASE}/api/tables?page={page}&size=100"
    try:
        txt, _ = fetch_text(u, timeout=15)
        d = json.loads(txt)
        return d.get("records", [])
    except Exception:
        return []

found_medical = []
with ThreadPoolExecutor(max_workers=10) as ex:
    for recs in ex.map(fetch_page, range(1, 31)):
        for r in recs:
            blob = f"{r.get('title','')} {r.get('provider','')} {r.get('description','')} {r.get('instruction','')}"
            if any(k in blob for k in MED_KW):
                found_medical.append(r)

# 去重并按 dataCount 排序（优先有真实数据行的表）
seen = set()
unique_med = []
for r in found_medical:
    sc = r.get("sourceCode")
    if sc and sc not in seen:
        seen.add(sc)
        unique_med.append(r)

unique_med.sort(key=lambda x: (x.get("dataCount") or 0), reverse=True)
print(f"共筛选出 {len(unique_med)} 张医疗健康相关公共数据表！")
for i, r in enumerate(unique_med[:15], 1):
    print(f"  {i:2d}. [{r.get('openType')}] {r.get('title')} | 提供方: {r.get('provider')} | 地区: {r.get('regionName')} | 行数: {r.get('dataCount')} | code: {r.get('sourceCode')}")

with open(os.path.join(OUT_DIR, "medical_tables_catalog.json"), "w", encoding="utf-8") as f:
    json.dump({
        "api_hints": api_hints,
        "working_detail_pattern": working_detail_pattern,
        "total_medical_found": len(unique_med),
        "tables": unique_med
    }, f, ensure_ascii=False, indent=2)

# 3. 尝试下载前 5 张有数据的医疗表真实明细样本
print("\n[3/3] 尝试拉取前 5 张医疗表真实数据内容...")
downloaded = 0
for r in unique_med[:8]:
    if downloaded >= 5:
        break
    sc = r.get("sourceCode")
    rf = r.get("rawJsonFile")
    candidates = []
    if working_detail_pattern:
        candidates.append(working_detail_pattern.replace("{sourceCode}", sc))
    if rf:
        candidates.append(f"{BASE}/{rf}")
    candidates.append(f"{BASE}/api/tables/{sc}")

    for url in candidates:
        try:
            txt, st = fetch_text(url, timeout=15)
            if st == 200 and (txt.strip().startswith("{") or txt.strip().startswith("[")):
                out_path = os.path.join(SAMPLE_DIR, f"{sc}.json")
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(txt)
                print(f"  已下载样本: {r.get('title')} -> {out_path} ({len(txt)} 字节)")
                downloaded += 1
                break
        except Exception:
            pass

print("\n全部完成！结果已保存至 data_probe/medical_tables_catalog.json 及 data_probe/medical_samples/")
print("回到对话里告诉我“已拉取完成”，我就能直接基于真实医疗表搭建可上云的系统代码！")
EOF

echo ""
read -n 1 -s -r -p "按任意键关闭此窗口..."
