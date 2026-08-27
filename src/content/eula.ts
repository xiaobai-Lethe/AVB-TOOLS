/**
 * 2026-08-28 08:36
 * 实现首次运行的责任声明与许可条款内容
 * by white 2026
 */
import license from '../../LICENSE?raw';

export const EULA_VERSION = 'avb-signing-safety-v1';
export const EULA_STORAGE_KEY = 'avb-tools:eula-accepted-version';

export interface EulaSection {
  title: string;
  paragraphs: string[];
  bullets?: string[];
}

export const EULA_SECTIONS: EulaSection[] = [
  {
    title: '本工具做什么',
    paragraphs: [
      'AVB Tools 在浏览器本地重建 Android Verified Boot 元数据：为分区镜像重新计算 hash / hashtree 描述符、生成并签名 vbmeta 结构、写回 AVB footer。它是桌面 avbtool 的浏览器移植，输出与 avbtool 逐字节一致。',
    ],
    bullets: [
      '镜像、密钥与产出文件全程留在本机浏览器，不上传任何服务器。',
      '签名算法、回滚索引、salt、属性描述符与分区大小全部显式呈现，不做隐藏推断。',
      '重建结果会被重新解析并校验签名，校验不通过即报错，不会伪装成功。',
    ],
  },
];

export const LICENSE_TEXT = license;
