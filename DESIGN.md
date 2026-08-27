---
name: AVB Tools
description: A quiet desktop instrument for rebuilding Android Verified Boot metadata, where every offset, salt and signature stays in plain sight.
colors:
  soft-silver-canvas: "#e9eef4"
  porcelain-surface: "#f1f4f8"
  raised-white: "#f7f9fc"
  soft-silver-muted: "#e8edf3"
  silver-hairline: "#d5dae1"
  graphite-ink: "#1c2025"
  graphite-secondary: "#555e69"
  calibrated-blue: "#176ed0"
  calibrated-blue-hover: "#0e5fb9"
  calibrated-blue-soft: "#e1edf9"
  verified-green: "#1d724e"
  caution-amber: "#8b5d00"
  destructive-red: "#bd343d"
  protocol-blue: "#2266ae"
  console-graphite: "#17191d"
  console-silver: "#d9dee6"
typography:
  display:
    fontFamily: "'Microsoft YaHei UI', 'Microsoft YaHei', -apple-system, 'PingFang SC', sans-serif"
    fontSize: "44px"
    fontWeight: 620
    lineHeight: 1.12
    letterSpacing: "0"
  headline:
    fontFamily: "'Microsoft YaHei UI', 'Microsoft YaHei', -apple-system, 'PingFang SC', sans-serif"
    fontSize: "22px"
    fontWeight: 620
    lineHeight: 1.3
    letterSpacing: "0"
  title:
    fontFamily: "'Microsoft YaHei UI', 'Microsoft YaHei', -apple-system, 'PingFang SC', sans-serif"
    fontSize: "14px"
    fontWeight: 640
    lineHeight: 1.35
    letterSpacing: "0"
  body:
    fontFamily: "'Microsoft YaHei UI', 'Microsoft YaHei', -apple-system, 'PingFang SC', sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0"
  label:
    fontFamily: "'Microsoft YaHei UI', 'Microsoft YaHei', -apple-system, 'PingFang SC', sans-serif"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "0"
  metadata:
    fontFamily: "'Microsoft YaHei UI', 'Microsoft YaHei', -apple-system, 'PingFang SC', sans-serif"
    fontSize: "10px"
    fontWeight: 400
    lineHeight: 1.35
    letterSpacing: "0"
  mono:
    fontFamily: "Consolas, 'Cascadia Mono', 'SFMono-Regular', monospace"
    fontSize: "11px"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0"
rounded:
  track: "2px"
  small: "4px"
  control: "6px"
  panel: "8px"
  chip: "11px"
  mark: "22px"
spacing:
  micro: "3px"
  xsmall: "5px"
  small: "8px"
  control: "10px"
  compact: "12px"
  panel: "14px"
  large: "18px"
  xlarge: "24px"
  launch: "34px"
components:
  button-primary:
    backgroundColor: "{colors.calibrated-blue}"
    textColor: "{colors.raised-white}"
    rounded: "{rounded.control}"
    height: "34px"
  input-field:
    backgroundColor: "{colors.raised-white}"
    textColor: "{colors.graphite-ink}"
    rounded: "{rounded.control}"
    height: "34px"
  navigation-item:
    textColor: "{colors.graphite-secondary}"
    rounded: "{rounded.control}"
    padding: "0 10px"
    height: "40px"
  status-chip:
    backgroundColor: "{colors.soft-silver-muted}"
    textColor: "{colors.graphite-secondary}"
    rounded: "{rounded.chip}"
    height: "22px"
  work-panel:
    backgroundColor: "{colors.porcelain-surface}"
    rounded: "{rounded.panel}"
    padding: "14px"
  file-slot:
    backgroundColor: "{colors.soft-silver-muted}"
    rounded: "{rounded.control}"
    height: "88px"
---

# Design System: AVB Tools

## Overview

**Creative North Star: "Setup Assistant Instrument Console"**

AVB Tools 与 EDL Web Flash 共享同一个视觉世界，这不是巧合而是要求：它们是同一套本地设备维护工具集，
用户会在同一次刷机流程里连续用到两者。切换工具不应该像切换产品。

这个世界把一件高风险的字节级工作变成一台安静的桌面仪器：石墨与柔银表面、发丝分隔线、单一校准强调色，
密度来自稳定的分区而不是拥挤的控件。它拒绝卡片网格式的 AI 仪表盘，也拒绝戏剧化的"控制中心"外观。

**关键特征**

- 石墨与柔银桌面表面，强调色只用于主命令、选中、进度与焦点。
- 静止时靠色阶分层；浮动阴影只属于引导页、菜单、消息与模态框。
- 紧凑、熟悉、精确的控件，hover / focus / press / disabled 都有即时反馈。
- 分区镜像、重建设置、执行、产出、日志各占稳定区域，切换工作区时日志始终可见。
- 功能性 Lucide 图标、可见焦点，状态永不只靠颜色传达。

## Colors

四套主题重映射同一组语义角色，不改变层级与行为：银白（`light`）、石墨（`dark`，默认）、
工作台（`industrial`）、柔和（`eye`）。

**校准强调色规则。** 主题强调色只用于主命令、选中、进度与焦点；语义状态保留自己的颜色。

**AA 动作色规则。** 实心命令使用专门的 `--action-fill` / `--action-text` 配对，四套主题都通过
WCAG AA 正常文本对比度。

## Typography

**字体栈：微软雅黑优先。** Windows 上 `Microsoft YaHei UI` 的中文字形带完整 hinting，比从
`Segoe UI Variable` 回退出来的中文锐利得多；等宽栈用 `Consolas` 打头，同样是 hinting 完整的字体。

`body` 上不设置 `-webkit-font-smoothing: antialiased`，也不用 `text-rendering: optimizeLegibility`——
这两项都会关掉 Windows 的次像素渲染与 hinting，正是中文发虚的来源。

**零字距规则。** 每个文本角色的 letter-spacing 都是 0；层级来自字号、字重、行高与分组。

**等宽字体的职责。** 摘要、salt、偏移、字节数、公钥指纹与日志一律使用等宽字体与表格数字。
长十六进制串必须可换行（`overflow-wrap: anywhere`），并在截断时通过 tooltip 提供全文。

## Layout

桌面外壳是一个满高仪器框架：208px 侧栏、54px 命令栏、主内容区最大 1880px、18px 水平内边距、
14px 面板间距。工作区网格是「弹性主区 + 320px 粘性检查栏」。日志控制台固定 250px 高。

响应式断点是显式的：

- 1400px：侧栏 184px，检查栏 300px。
- 1180px：检查栏落到主区下方，不再粘性。
- 900px：侧栏变成横向可滚动导航条，所有交互目标涨到 44px。
- 680px：命令栏换行，引导页边距收到 14px，标题降到 34px。

## Elevation & Depth

默认是色调分层：canvas、sidebar、surface、raised、muted、strong 六级表面加 1px 边框完成结构工作。
浮动阴影只出现在必须临时凌驾于仪器之上的表面：引导页、菜单、消息、模态框。

**工作台表面规则。** 用相邻色阶和发丝边框建立层级，不要让普通面板浮起来。

## Shapes

操作型语言紧凑、微方：进度轨道 2px、复选框与菜单项 4px、控件与导航 6px、面板与模态框 8px。
22px 只留给引导页的产品标记。边框一律 1px 且承担结构职责；容器把表格、行与进度裁到父级圆角。

## Components

### 文件槽位

88px 最小高度的工作台方块，6px 圆角。空态显示用途提示（哪个内核版本对应哪个分区），
填充态用 verified-green 边框与图标表示，并在元数据行显示解析出的算法与分区类型。
支持点击与拖放，清除动作是独立的图标按钮，与选择动作分开在带分隔线的元数据行里。

### 状态标记

22px 高、11px 药丸圆角、10px 字号。每个标记同时携带图标、文本与语义色——签名状态尤其如此：
`valid` / `unsigned` / `digestMismatch` / `signatureMismatch` 四态各有独立图标与文案，
绝不只用颜色区分。

### 进度

4px 稳定轨道，仅用 `transform: scaleX()` 以 100ms 线性推进。完成态换成 verified-green，
失败态换成 destructive-red。摘要计算有确定比例，签名阶段没有，用不定态扫掠表示——
但在 `prefers-reduced-motion` 下退化为静态半透明填充。

### 日志控制台

固定深色表面，11px 等宽，时间列固定 68px 宽并使用表格数字。日志行永不动画：
新行到达时只是滚动跟随。级别用颜色加文本内容双重编码。

### avbtool 报告

`info_image` 的原格式输出用深色控制台表面呈现，保留原始空格对齐，便于与桌面工具逐行比对。
提供复制按钮。

## Motion

引导页欢迎场景：产品标记 840ms `power3.out` 从深度与位移中解析，文案与操作 520ms 交错 80ms。
场景切换 420ms `power3.out`。工作台内部只有两处动效：按钮按压 100ms 缩放到 0.98，进度填充 100ms 线性。

`prefers-reduced-motion: reduce` 时所有过渡缩到 0.01ms，不定态进度改为静态填充，GSAP 直接跳到终态。

## Do's and Don'ts

### Do

- 把分区镜像、重建设置、执行、产出、日志放在稳定且持续可见的区域。
- 用色阶变化、1px 分隔线与 6-8px 操作圆角建立层级。
- 用主题的 AA 动作配对做实心命令，语义色做成功、警告、危险与协议信息。
- 让每一个偏移、大小、salt 与摘要都可读、可复制、可核对。
- 在执行前把阻塞原因写在按钮旁边，而不是等用户点了才报错。

### Don't

- 不要把工作区变成卡片网格仪表盘或戏剧化控制中心。
- 不要用渐变、装饰性光晕、Emoji 或无意义图标暗示技术深度。
- 不要让普通面板浮起来；阴影只属于引导页、菜单、消息与模态框。
- 不要只用颜色表达签名状态、分区类型或校验结果。
- 不要给日志行、表格行或持续变化的运行数据加动画。
- 不要在 900px 断点把交互目标缩到 44px 以下。
- 不要用 `-webkit-font-smoothing` 或 `optimizeLegibility`；它们让中文在 Windows 上发虚。
