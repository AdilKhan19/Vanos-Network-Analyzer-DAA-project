import { buildModel } from '../../src/lib/network'
import { createGraph } from '../../src/lib/graph'
import { computeBackbone } from '../../src/lib/backbone'
import { ASSETS, LINKS } from './network'

/** A fixed 21-node test network used only by the algorithm checks. The app never reads it. */
export const DEMO_MODEL = buildModel({
  key: 'fixture',
  kind: 'demo',
  assets: ASSETS,
  links: LINKS,
  defaultSource: 'inet',
  lockedLink: 'l1',
  trustLinks: new Set(['l22', 'l23', 'l24', 'l25', 'l26']),
  trunkLinks: new Set(['l2', 'l3', 'l7', 'l8']),
})
export const GRAPH = createGraph(ASSETS, LINKS)
export const BACKBONE = computeBackbone(ASSETS, LINKS, GRAPH, ASSETS.filter((a) => a.critical))
