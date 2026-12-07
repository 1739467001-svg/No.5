#!/bin/bash
# 一键探查 hzdata.coze.site 公共数据接口结构与医疗相关表
# 双击即可在 macOS 终端运行，结果保存在本目录的 data_probe/ 文件夹中

cd "$(dirname "$0")"
mkdir -p data_probe

echo "=========================================="
echo "正在探查比赛公共数据接口: https://hzdata.coze.site"
echo "=========================================="

python3 - << 'EOF'
import urllib.request
import urllib.parse
import json
import os

BASE = "https://hzdata.coze.site"
OUT_DIR = "data_probe"

def fetch_json(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        "Accept": "application/json, text/plain, */*"
    })
    with urllib.request.urlopen(req, timeout=20) as resp:
        text = resp.read().decode("utf-8", errors="replace")
        try:
            return json.loads(text), text
        except Exception:
            return None, text

# 1. 拉取第 1 页目录（查看标准返回结构）
url1 = f"{BASE}/api/tables?page=1&size=20"
print(f"\n[1/2] 请求: {url1}")
try:
    data1, raw1 = fetch_json(url1)
    with open(os.path.join(OUT_DIR, "tables_page1.json"), "w", encoding="utf-8") as f:
        if data1 is not None:
            json.dump(data1, f, ensure_ascii=False, indent=2)
        else:
            f.write(raw1)
    print("已保存 -> data_probe/tables_page1.json")
    if isinstance(data1, dict):
        print("顶层字段:", list(data1.keys()))
except Exception as e:
    print("请求失败:", e)

# 2. 尝试常见搜索参数检索医疗相关数据表
keywords = ["医院", "医疗", "卫健", "药店", "医保", "门诊"]
param_candidates = ["keyword", "search", "q", "name", "title"]
medical_results = {}

print("\n[2/2] 正在尝试检索医疗/医院相关公共数据表...")
working_param = None

# 先测哪个搜索参数生效
for p in param_candidates:
    test_url = f"{BASE}/api/tables?page=1&size=5&{p}={urllib.parse.quote('医院')}"
    try:
        d, _ = fetch_json(test_url)
        if d is not None:
            # 简单判断是否与第1页结果不同
            if json.dumps(d, ensure_ascii=False) != json.dumps(data1, ensure_ascii=False):
                working_param = p
                print(f"检测到有效搜索参数: {p}")
                break
    except Exception:
        pass

if working_param:
    for kw in keywords:
        u = f"{BASE}/api/tables?page=1&size=20&{working_param}={urllib.parse.quote(kw)}"
        try:
            d, _ = fetch_json(u)
            medical_results[kw] = d
            print(f"  - 关键词「{kw}」拉取完成")
        except Exception as e:
            print(f"  - 关键词「{kw}」失败: {e}")
else:
    print("未自动识别到搜索参数，改为拉取前 5 页目录供本地筛选...")
    for pg in range(1, 6):
        u = f"{BASE}/api/tables?page={pg}&size=50"
        try:
            d, _ = fetch_json(u)
            medical_results[f"page_{pg}"] = d
        except Exception as e:
            print(f"  - 第 {pg} 页失败: {e}")

with open(os.path.join(OUT_DIR, "medical_search_results.json"), "w", encoding="utf-8") as f:
    json.dump({
        "working_param": working_param,
        "results": medical_results
    }, f, ensure_ascii=False, indent=2)

print("已保存 -> data_probe/medical_search_results.json")
print("\n全部完成！回到对话里告诉我“已运行完成”，我就会直接读取 data_probe/ 里的真实数据表。")
EOF

echo ""
read -n 1 -s -r -p "按任意键关闭此窗口..."
