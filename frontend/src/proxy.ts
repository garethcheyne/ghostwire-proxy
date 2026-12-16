import { NextResponse, type NextRequest } from 'next/server'

// Better Auth's session cookie (cookiePrefix 'gwp' in src/lib/auth.ts; the __Secure- form when
// BETTER_AUTH_URL is https). backend/app/core/auth_session.py reads the same two names.
const SESSION_COOKIES = ['__Secure-gwp.session_token', 'gwp.session_token']

export function proxy(request: NextRequest) {
  let path = request.nextUrl.pathname
  try {
    path = decodeURIComponent(path)
  } catch {
    // malformed escapes: judge the raw path
  }

  // The API's /api/internal/* routes are for co-located services only (the proxy
  // container, the updater, this app's server side). Runs before the rewrites in
  // next.config.ts, and looks at the decoded path so encoded or doubled-slash
  // spellings ("/api/%69nternal", "/api//internal") are refused too.
  if (/^\/api\/+internal(\/|$)/i.test(path.replace(/\\/g, '/'))) {
    return new NextResponse('Not Found', { status: 404, headers: { 'Cache-Control': 'no-store' } })
  }

  // Dashboard pages: no session cookie at all means signed out, so go to sign-in before any of
  // the dashboard is sent. This only checks that the cookie exists (cheap, no database); the
  // dashboard layout still asks Better Auth whether the session is valid, and every API call
  // checks it too (a 401 sends the browser to sign-in, src/lib/api.ts).
  if (request.nextUrl.pathname.startsWith('/dashboard')) {
    if (!SESSION_COOKIES.some((name) => request.cookies.has(name))) {
      const login = new URL('/auth/login', request.url)
      login.searchParams.set('next', request.nextUrl.pathname + request.nextUrl.search)
      return NextResponse.redirect(login)
    }
  }

  return NextResponse.next()
}

export const config = {
  matcher: ['/api/:path*', '/dashboard', '/dashboard/:path*'],
}
