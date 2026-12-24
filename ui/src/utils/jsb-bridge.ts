/**
 * JSB -> MaxKB 单向凭证安全桥（替代 URL query 传参）。
 *
 * 安全约束：
 * 1) 凭证只由宿主页通过 postMessage 发给本 iframe；本 iframe 只向 parent 发送「请求凭证」信号，永不外发凭证内容；
 * 2) 接收消息校验 event.source === window.parent，event.origin 与已绑定来源或 document.referrer 的 origin 一致；
 * 3) 凭证只保存在内存中，不落 localStorage、不进路由 URL；随对话 form_data 发送给后端用于 MCP Header 模板渲染。
 */

export const JSB_MSG_REQUEST_CREDENTIALS = 'jsb:request-credentials'
export const JSB_MSG_CREDENTIALS = 'jsb:chat-credentials'
export const JSB_MSG_CREDENTIALS_ACK = 'jsb:credentials-ack'

let trustedParentOrigin = ''
let mcpSessionToken = ''
let chatIdentityToken = ''
let listenersInstalled = false

function deriveInitialParentOrigin(): string {
  if (document.referrer) {
    try {
      return new URL(document.referrer).origin
    } catch {
      // ignore
    }
  }
  return ''
}

function postToParent(type: string, extra: Record<string, unknown> = {}) {
  if (window.parent === window) return
  window.parent.postMessage({ type, ...extra }, trustedParentOrigin || '*')
}

export function getJsbMcpSessionToken(): string {
  return mcpSessionToken
}

export function getJsbChatIdentityToken(): string {
  return chatIdentityToken
}

export function installJsbBridge(timeoutMs = 3000): Promise<void> {
  if (window.parent === window) {
    return Promise.resolve()
  }
  if (!trustedParentOrigin) {
    trustedParentOrigin = deriveInitialParentOrigin()
  }
  if (!listenersInstalled) {
    listenersInstalled = true
    window.addEventListener('message', (event: MessageEvent) => {
      if (event.source !== window.parent) return
      if (trustedParentOrigin && event.origin !== trustedParentOrigin) return
      const data = event.data as Record<string, unknown> | null
      if (!data || typeof data !== 'object' || data.type !== JSB_MSG_CREDENTIALS) return
      if (!trustedParentOrigin && event.origin) {
        trustedParentOrigin = event.origin
      }
      if (typeof data.mcpSession === 'string') mcpSessionToken = data.mcpSession
      if (typeof data.chatIdentity === 'string') chatIdentityToken = data.chatIdentity
      postToParent(JSB_MSG_CREDENTIALS_ACK, {
        hasMcpSession: Boolean(mcpSessionToken),
        hasChatIdentity: Boolean(chatIdentityToken),
      })
    })
  }

  const isEmbed = new URLSearchParams(window.location.search).get('mode') === 'embed'
  postToParent(JSB_MSG_REQUEST_CREDENTIALS)
  const retryTimer = window.setInterval(() => postToParent(JSB_MSG_REQUEST_CREDENTIALS), 500)
  return new Promise((resolve) => {
    const start = Date.now()
    const timer = window.setInterval(() => {
      const done = !isEmbed || Boolean(mcpSessionToken || chatIdentityToken) || Date.now() - start > timeoutMs
      if (done) {
        window.clearInterval(timer)
        window.clearInterval(retryTimer)
        resolve()
      }
    }, 50)
  })
}
