"""
模块一：Prompt 注入检测占位模块（Stub）
负责人开发时在此文件中实现本地规则与云端 Guard 模型的概率检测逻辑。
"""

from typing import Any, Dict


async def scan_prompt(text: str, app_config: dict) -> dict:
    # TODO: 待实现本地脚本 + 云端模型概率扫描逻辑
    _ = (text, app_config)
    return {
        "local_score": 0.0,
        "llm_prob": 0.0,
        "final_prob": 0.0,
        "decision": "allow",
        "category": "safe",
        "reason": "扫描逻辑待接入（当前默认放行）",
        "matched_rules": [],
        "stub": True,
    }
