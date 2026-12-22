import bwip from 'bwip-js/node'
import qrcode from 'qrcode-generator'
import { Resvg } from '@resvg/resvg-js'
import { get } from '../db.ts'
import { frame, renderQr } from '../../public/qr-render.js'
import type { Design, Link } from './links.ts'

export function payload(link: Pick<Link, 'code' | 'gtin'>, base: string, format: string) {
  if (format === 'gs1-digital-link') return `${base}/${link.code}/01/${link.gtin}`
  if (format === 'gs1-datamatrix' || format === 'gs1-databar') return `(01)${link.gtin}`
  return `${base}/${link.code}`
}

export function logoUri(id: number | null) {
  const l = id && get('SELECT mime, data FROM logos WHERE id = ?', id)
  return l ? `data:${l.mime};base64,${Buffer.from(l.data).toString('base64')}` : ''
}

const BWIP: Record<string, string> = { datamatrix: 'datamatrix', aztec: 'azteccode', pdf417: 'pdf417', maxicode: 'maxicode', 'gs1-datamatrix': 'gs1datamatrix', 'gs1-databar': 'databaromni' }

export function codeSvg(text: string, design: Design): string {
  const bcid = BWIP[design.format]
  if (!bcid) return renderQr(qrcode, text, design, logoUri(design.logoId))
  const svg = bwip.toSVG({ bcid, text, scale: 4, barcolor: design.fg.slice(1), ...(design.format === 'gs1-databar' ? { height: 14 } : {}) } as Parameters<typeof bwip.toSVG>[0])
  const [, w, h] = svg.match(/viewBox="0 0 ([\d.]+) ([\d.]+)"/)!
  const unit = bcid === 'databaromni' || bcid === 'pdf417' ? 4 : 8
  return frame({ svg: svg.replace(/^[\s\S]*?<svg[^>]*>/, '').replace(/<\/svg>\s*$/, ''), w: Number(w), h: Number(h), unit }, design)
}

export const toPng = (svg: string, width: number) => new Resvg(svg, { fitTo: { mode: 'width', value: width }, font: { loadSystemFonts: false } }).render().asPng()
export const linkSvg = (link: Link, base: string, design = link.design) => codeSvg(payload(link, base, design.format), design)
