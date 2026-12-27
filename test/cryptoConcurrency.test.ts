import { mapWithConcurrency } from "../src/util/cryptoConcurrency.js"

function gate() {
  let resolve!: () => void
  const promise = new Promise<void>((done) => {
    resolve = done
  })
  return { promise, resolve }
}

test.each([0, -1, 1.5, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1])(
  "rejects an invalid crypto concurrency limit: %s",
  async (limit) => {
    await expect(mapWithConcurrency([0], limit, (item) => Promise.resolve(item))).rejects.toThrow(
      "maxConcurrentCryptoOperations must be a positive safe integer",
    )
  },
)

test.each([1, 2, 4, 32])("bounds jobs with a limit of %i", async (limit) => {
  const ready = gate()
  let active = 0
  let peak = 0
  const items = Array.from({ length: 12 }, (_, i) => i)
  const result = mapWithConcurrency(items, limit, async (item) => {
    active++
    peak = Math.max(peak, active)
    await ready.promise
    active--
    return item * 2
  })
  expect(active).toBe(Math.min(limit, items.length))
  ready.resolve()
  expect(await result).toEqual(items.map((item) => item * 2))
  expect(peak).toBe(Math.min(limit, items.length))
  expect(active).toBe(0)
})

test("preserves input order when jobs finish in reverse order", async () => {
  const gates = Array.from({ length: 4 }, gate)
  const completed: number[] = []
  const result = mapWithConcurrency([0, 1, 2, 3], 4, async (item) => {
    await gates[item]!.promise
    completed.push(item)
    return item * 2
  })
  for (const g of gates.slice().reverse()) g.resolve()
  expect(await result).toEqual([0, 2, 4, 6])
  expect(completed).toEqual([3, 2, 1, 0])
})

test.each([false, true])("stops scheduling after a failure (async: %s)", async (asyncError) => {
  const error = new Error("job failed")
  let started = 0
  const result = mapWithConcurrency([0, 1, 2, 3, 4, 5], 2, () => {
    started++
    if (asyncError) return Promise.reject(error)
    throw error
  })
  await expect(result).rejects.toBe(error)
  expect(started).toBeLessThanOrEqual(2)
})

test("handles an empty input without starting a job", async () => {
  expect(
    await mapWithConcurrency([], 16, () => {
      throw new Error("unexpected job")
    }),
  ).toEqual([])
})

test("waits for active jobs before propagating a failure", async () => {
  const ready = gate()
  const error = new Error("job failed")
  let active = 0
  const result = mapWithConcurrency([0, 1, 2], 2, async (item) => {
    if (item === 0) throw error
    active++
    await ready.promise
    active--
    return item
  })
  let settled = false
  const observed = result.catch((failure: unknown) => {
    settled = true
    return failure
  })
  await new Promise((resolve) => setTimeout(resolve, 0))
  expect(settled).toBe(false)
  expect(active).toBe(1)
  ready.resolve()
  expect(await observed).toBe(error)
  expect(active).toBe(0)
})
