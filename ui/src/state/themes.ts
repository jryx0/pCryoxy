export const themes = [
  { id: "slate-ocean", name: "深海石板", en: "Slate Ocean", description: "冷蓝重音搭配深海石板", tag: "默认深色" },
  { id: "obsidian-emerald", name: "极客黑曜", en: "Obsidian Emerald", description: "黑曜石碳底搭配赛博翠绿", tag: "低眩光" },
  { id: "midnight-amethyst", name: "赛博紫晶", en: "Midnight Amethyst", description: "暗夜靛紫与电光紫罗兰", tag: "深色" },
  { id: "graphite-amber", name: "暖炭琥珀", en: "Graphite Amber", description: "暖石墨灰底配琥珀金", tag: "护眼" },
  { id: "cloud-daylight", name: "云白清蓝", en: "Cloud Daylight", description: "通透云白画布与皇家蓝", tag: "日间" },
  { id: "alabaster-mint", name: "纸墨晨雾", en: "Alabaster Mint", description: "宣纸米白与深青绿", tag: "柔和日间" },
] as const;
export type ThemeId = typeof themes[number]["id"];
