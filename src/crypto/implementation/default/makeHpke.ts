import { CipherSuite, KemInterface } from "@hpke/core"
import { Hpke, HpkeAlgorithm } from "../../hpke.js"
import { makeGenericHpke } from "../hpke.js"
import { makeAead } from "./makeAead.js"
import { makeKdf } from "./makeKdfImpl.js"
import { makeDhKem } from "./makeDhKem.js"

export async function makeHpke(
  hpkealg: Omit<HpkeAlgorithm, "kem"> & { kem: HpkeAlgorithm["kem"] | KemInterface },
): Promise<Hpke> {
  const [aead, aeadInterface] = await makeAead(hpkealg.aead)
  const cs = new CipherSuite({
    kem: typeof hpkealg.kem === "string" ? await makeDhKem(hpkealg.kem) : hpkealg.kem,
    kdf: makeKdf(hpkealg.kdf),
    aead: aeadInterface,
  })

  return makeGenericHpke(aead, cs)
}
