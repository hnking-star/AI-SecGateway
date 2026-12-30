"""
模块三：敏感数据识别与脱敏（DLP）占位模块（Stub）
负责人开发时在此文件中实现敏感信息识别、掩码/AES 加密替换与还原逻辑。
"""


async def scan_dlp(text: str, direction: str) -> dict:
    # TODO: 待实现敏感数据识别与脱敏逻辑
    _ = direction
    return {
        "processed_text": text,
        "decision": "allow",
        "action": "allow",
        "hits": [],
        "reason": "扫描逻辑待接入（当前默认放行）",
        "stub": True,
    }
