/**
 * Bundle entry for the live map's uncertainty overlay.
 *
 * `mapUncertainty.ts` is now plain: it reaches `src/lib/position.ts` and nothing
 * else, so esbuild could take it directly. The entry stays because the tests also
 * assert against `RING_LIMIT_M` and because the aliases in the npm script are
 * what make a mistake here loud -- if a future import drags the Tauri bridge back
 * into this module, the bundle fails rather than quietly pulling a stub in.
 *
 * It used to be necessary: through `report/archive` the module reached the shell
 * and SQL plugins, and through `report/surveyMap` it reached MapLibre's
 * stylesheet, for four helpers and one constant.
 */
export * from '../../src/lib/mapUncertainty';
export * from '../../src/lib/map/featureDiff';
export * from '../../src/lib/map/spread';
// The mark images and the unlocated groups' colour: pure arithmetic, no MapLibre.
export * from '../../src/lib/map/markIcons';
export { groupUnresolved, GROUP_SEVERITY_CLASSES, SPREAD_DOT_CLASSES } from '../../src/lib/map/unresolvedGroups';
export { apMark } from '../../src/lib/apMarks';
// How the vehicle is drawn while following: the heading rule, the stationary hold, the zoom.
export * from '../../src/lib/map/vehicleDisplay';
