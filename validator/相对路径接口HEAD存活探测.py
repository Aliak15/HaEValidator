import json
import sys
import re
import requests

# 接口HEAD存活探测
# 相对路径接口正则 ['"`](\.{1,2}/[\w\.\-\\:/\?\[\]\{\}&%=$]{3,})


def validate(rulename, data):

    """
    发送HEAD请求，如果状态码不是404则返回high
    如果敏感路径或请求异常 返回medium
    如果404 返回low
    """
    #return "medium"
    danger = ["del", "remove", "update", "reset", "clean", "/rm", "clear", "modify", "logout"]
    for i in danger:
        if i in data:
            return "medium"
    try:
        response = requests.head(data, timeout=10)
        if (404 != response.status_code):
            return "high"
        return "low"
    except requests.RequestException:
            return "medium"

def main():
    data = json.load(sys.stdin)
    items = data.get("items", [])
    rulename = data.get("rule", {}).get("name", "")
    results = []
    for item in items:
        index = item.get("index", 0)
        url = item.get("data", {}).get("url", "")
        uri = re.match(r'(https?://[\w\-\.:]+/[^\?\.]+/)', url)[1]
        match = item.get("data", {}).get("match", "")
        
        tags = validate("", uri+match)

        results.append({"index": index, "tags": tags})

    print(json.dumps({"results": results}))

main()
