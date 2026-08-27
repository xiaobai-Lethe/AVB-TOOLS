/**
 * 2026-08-28 08:55
 * 实现 AVB 描述符列表的密集表格展示
 * by white 2026
 */
import { Table, Tooltip } from '@arco-design/web-react';
import type { AvbDescriptor } from '../types/avb';
import { formatBytes, shortenHex } from '../utils/format';

interface DescriptorRow {
  key: string;
  kind: string;
  target: string;
  algorithm: string;
  size: string;
  fingerprint: string;
  fullFingerprint: string;
  flags: number;
}

const KIND_LABEL: Record<AvbDescriptor['type'], string> = {
  hash: 'Hash',
  hashtree: 'Hashtree',
  chain: 'Chain Partition',
  prop: 'Prop',
  kernelCmdline: 'Kernel Cmdline',
  unknown: 'Unknown',
};

function toRow(descriptor: AvbDescriptor, index: number): DescriptorRow {
  const base = { key: `${descriptor.type}-${index}`, kind: KIND_LABEL[descriptor.type] };
  switch (descriptor.type) {
    case 'hash':
      return {
        ...base,
        target: descriptor.partitionName,
        algorithm: descriptor.hashAlgorithm,
        size: formatBytes(descriptor.imageSize),
        fingerprint: shortenHex(descriptor.digest),
        fullFingerprint: `digest ${descriptor.digest}\nsalt ${descriptor.salt}`,
        flags: descriptor.flags,
      };
    case 'hashtree':
      return {
        ...base,
        target: descriptor.partitionName,
        algorithm: descriptor.hashAlgorithm,
        size: formatBytes(descriptor.imageSize),
        fingerprint: shortenHex(descriptor.rootDigest),
        fullFingerprint:
          `root digest ${descriptor.rootDigest}\nsalt ${descriptor.salt}\n` +
          `tree ${descriptor.treeOffset} + ${descriptor.treeSize} 字节`,
        flags: descriptor.flags,
      };
    case 'chain':
      return {
        ...base,
        target: descriptor.partitionName,
        algorithm: `rollback loc ${descriptor.rollbackIndexLocation}`,
        size: '—',
        fingerprint: shortenHex(descriptor.publicKeySha1),
        fullFingerprint: `public key (sha1) ${descriptor.publicKeySha1}`,
        flags: descriptor.flags,
      };
    case 'prop':
      return {
        ...base,
        target: descriptor.key,
        algorithm: '—',
        size: '—',
        fingerprint: descriptor.value,
        fullFingerprint: `${descriptor.key} -> '${descriptor.value}'`,
        flags: 0,
      };
    case 'kernelCmdline':
      return {
        ...base,
        target: '—',
        algorithm: '—',
        size: '—',
        fingerprint: descriptor.kernelCmdline,
        fullFingerprint: descriptor.kernelCmdline,
        flags: descriptor.flags,
      };
    default:
      return {
        ...base,
        target: `tag ${descriptor.tag}`,
        algorithm: '—',
        size: `${descriptor.data.length / 2} 字节`,
        fingerprint: shortenHex(descriptor.data),
        fullFingerprint: descriptor.data,
        flags: 0,
      };
  }
}

export function DescriptorTable({ descriptors }: { descriptors: AvbDescriptor[] }) {
  const data = descriptors.map(toRow);

  return (
    <Table
      size="mini"
      border={{ wrapper: true, cell: false }}
      pagination={false}
      data={data}
      scroll={{ y: 320 }}
      noDataElement={<span style={{ fontSize: 11 }}>该镜像没有任何描述符</span>}
      columns={[
        { title: '类型', dataIndex: 'kind', width: 130 },
        { title: '目标', dataIndex: 'target', width: 150, ellipsis: true },
        { title: '算法 / 位置', dataIndex: 'algorithm', width: 130 },
        { title: '大小', dataIndex: 'size', width: 100 },
        {
          title: '指纹 / 值',
          dataIndex: 'fingerprint',
          render: (value: string, row: DescriptorRow) => (
            <Tooltip content={<pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{row.fullFingerprint}</pre>}>
              <span className="mono truncate" style={{ display: 'block' }}>
                {value}
              </span>
            </Tooltip>
          ),
        },
        {
          title: '标志',
          dataIndex: 'flags',
          width: 70,
          render: (value: number) => <span className="numeric">{value}</span>,
        },
      ]}
    />
  );
}
