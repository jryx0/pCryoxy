import type { Result } from "../api/contract";
import { errorText } from "../api/errors";
import { apiClient } from "../state/store";

// The write replaces the entire membership, including nodes outside the current page.
export async function moveNodes(id: string, ids: string[]): Promise<string | null> {
  const nodeIds = new Set(ids);
  const visited = new Set<string>();
  let cursor: string | null = null;
  let revision: string | null = null;
  do {
    const result: Result<"nodes_list"> = await apiClient.call("nodes_list", { cursor, limit: 100 });
    if (!result.ok) return errorText(result.error);
    if (revision !== null && revision !== result.stamp.configRevision) return "配置已更改，请重试。";
    revision = result.stamp.configRevision;
    for (const node of result.value.items) if (node.subscriptionId === id) nodeIds.add(node.id);
    cursor = result.value.nextCursor;
    if (cursor && (visited.has(cursor) || visited.size >= 999)) return "节点分页异常，无法安全更新分组。";
    if (cursor) visited.add(cursor);
  } while (cursor);
  if (apiClient.currentStamp.configRevision !== revision) return "配置已更改，请重试。";
  const result = await apiClient.call("subscription_nodes_set", { id, nodeIds: [...nodeIds] });
  return result.ok ? null : errorText(result.error);
}
