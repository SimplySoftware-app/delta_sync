import { cookies, headers } from "next/headers"
import { cache } from "react"

import { LOCALE_COOKIE, type Locale, resolveLocale } from "@/lib/locale"

export const getLocale = cache(async (): Promise<Locale> => {
  const cookieStore = await cookies()
  const headerStore = await headers()
  return resolveLocale(
    cookieStore.get(LOCALE_COOKIE)?.value,
    headerStore.get("accept-language"),
  )
})
