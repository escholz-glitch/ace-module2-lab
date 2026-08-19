/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  const normalized = ip.trim().toLowerCase()

  // IPv4 check
  const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
  const match = normalized.match(ipv4Regex)
  if (match) {
    const parts = match.slice(1).map(Number)
    if (parts.some(p => p < 0 || p > 255)) return false
    const [first, second] = parts

    // 127.0.0.0/8 (Loopback)
    if (first === 127) return true
    // 10.0.0.0/8 (Private)
    if (first === 10) return true
    // 172.16.0.0/12 (Private)
    if (first === 172 && (second >= 16 && second <= 31)) return true
    // 192.168.0.0/16 (Private)
    if (first === 192 && second === 168) return true
    // 169.254.0.0/16 (Link-local)
    if (first === 169 && second === 254) return true
    // 0.0.0.0/8 (Broadcast/wildcard)
    if (first === 0) return true
    // 100.64.0.0/10 (CGNAT)
    if (first === 100 && (second >= 64 && second <= 127)) return true

    return false
  }

  // IPv6 check
  // Loopback ::1
  if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') return true
  // Unique local: fc00::/7 (fd00::/8 and fc00::/8)
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
  // Link-local: fe80::/10
  if (/^fe[89ab]/i.test(normalized)) return true
  // Unspecified ::
  if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true

  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsed = new URL(urlStr)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false
    }
    const hostname = parsed.hostname.toLowerCase()
    if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.localhost')) {
      return false
    }

    if (isPrivateIp(hostname)) {
      return false
    }

    try {
      const lookupResult = await dns.promises.lookup(parsed.hostname, { all: true })
      for (const entry of lookupResult) {
        if (isPrivateIp(entry.address)) {
          return false
        }
      }
    } catch (dnsErr) {
      // If DNS lookup fails, fetch will fail as well. We return true so that
      // legitimate or placeholder domains in offline environments can gracefully
      // handle the fetch failure via original catch logic instead of getting blocked entirely.
      return true
    }

    return true
  } catch (e) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url !== 'string') {
        res.location(process.env.BASE_PATH + '/profile')
        res.redirect(process.env.BASE_PATH + '/profile')
        return
      }
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          if (!await isSafeUrl(url)) {
            next(new Error('Blocked unsafe URL'))
            return
          }
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
