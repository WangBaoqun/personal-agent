"""从用户原始输入提取可信字面量（重导出自 db.models，保持模块依赖单向无环）。"""

from personal_agent.db.models import extract_trusted_literals

__all__ = ["extract_trusted_literals"]
