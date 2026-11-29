import type { ApiError, ErrorCode } from "./generated";

const CODE_TEXT: Record<ErrorCode, string> = {
  invalid_input: "输入内容不符合要求，请检查后重试",
  unsupported_capability: "当前平台或核心版本不支持该能力",
  nested_group_not_supported: "策略组成员只能是节点，暂不支持嵌套其他策略组",
  fingerprint_conflict: "导入内容与现有节点指纹冲突，需要您选择处理方式",
  referenced: "目标仍被策略组或分流规则引用，请先解除引用",
  revision_conflict: "配置已被其他操作更新，请刷新后重试",
  request_id_conflict: "请求编号冲突，请重试",
  permission_denied: "权限不足，操作被拒绝",
  confirmation_required: "高危操作需要先完成二次确认",
  cancelled: "操作已取消",
  cannot_cancel: "该操作已进入不可取消阶段",
  secret_unavailable: "凭据存储不可用，请检查系统凭据服务",
  core_unavailable: "核心未运行或不可用，请先启动连接",
  deadline_unknown: "核心响应超时，结果待核对",
  preflight_failed: "配置预检未通过，未应用到核心",
  geo_tag_missing: "规则引用的 Geo 标签在当前数据包中不存在",
  integrity_failed: "更新包完整性校验失败，已拒绝安装",
  incompatible_version: "版本不兼容当前平台或桥接协议",
  protect_failed: "VPN 套接字保护失败",
  repair_required: "本地数据需要修复",
  disk_memory_diverged: "磁盘配置与运行内存不一致，写操作已冻结",
  operation_not_found: "未找到对应的操作记录",
  internal_error: "内部错误，请稍后重试",
};

const FIELD_TEXT: Record<string, string> = {
  members: "策略组成员",
  rules: "分流规则",
  expected_revision: "配置版本",
  expectedRevision: "配置版本",
  request_id: "请求编号",
  requestId: "请求编号",
  subscriptionFetch: "订阅拉取",
};

export function errorText(error: Pick<ApiError, "code" | "field">): string {
  if (error.field === "subscriptionFetch") {
    if (error.code === "invalid_input") return "订阅内容无效或含无法识别的行，无法安全清理下线节点";
    if (error.code === "deadline_unknown") return "订阅请求超时";
    if (error.code === "preflight_failed") return "订阅 TLS 连接失败";
    if (error.code === "core_unavailable") return "订阅网络请求失败";
  }
  const base = CODE_TEXT[error.code] ?? `未知错误（${error.code}）`;
  if (!error.field) return base;
  const field = FIELD_TEXT[error.field] ?? error.field;
  return `${field}：${base}`;
}

export function fieldLabel(field: string | null): string | null {
  return field ? (FIELD_TEXT[field] ?? field) : null;
}

/** Transport level failure surfaced as an ApiError-shaped object for uniform handling. */
export function transportError(code: ErrorCode = "internal_error", retryable = true): ApiError {
  return { code, messageKey: code, field: null, retryable, operationId: null };
}
