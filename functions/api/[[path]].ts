import { handleGatewayRequest } from "../../apps/edge-gateway/src/index.ts"
import type { EdgeContext } from "../../apps/edge-gateway/src/types.ts"

export async function onRequest(context: EdgeContext): Promise<Response> {
  return handleGatewayRequest(context)
}
