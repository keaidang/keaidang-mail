import * as React from "react"

const THEME_STORAGE_KEY = "keaidang:theme"
const THEME_CHANGE_EVENT = "keaidang:theme-change"
const THEME_TRANSITION_MS = 180
let themeTimer: number | undefined
let themeInitialized = false

function readStoredTheme(): "dark" | "light" | null {
  try {
    const value = localStorage.getItem(THEME_STORAGE_KEY)
    if (value === "dark" || value === "light") return value
  } catch {
    // Ignore storage access errors (e.g. private browsing restrictions).
  }
  return null
}

export function getInitialTheme(): boolean {
  const stored = readStoredTheme()
  if (stored === "dark") return true
  if (stored === "light") return false
  if (document.documentElement.classList.contains("dark")) return true
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false
}

export function applyTheme(dark: boolean, animated = false, persist = true) {
  const root = document.documentElement
  const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false
  const updateTheme = () => {
    root.classList.toggle("dark", dark)
    root.style.colorScheme = dark ? "dark" : "light"
    if (persist) {
      try {
        localStorage.setItem(THEME_STORAGE_KEY, dark ? "dark" : "light")
      } catch {
        // Ignore storage write errors.
      }
    }
    window.dispatchEvent(new CustomEvent<boolean>(THEME_CHANGE_EVENT, { detail: dark }))
  }

  if (!animated || reduceMotion) {
    root.classList.remove("theme-transition")
    root.style.removeProperty("--theme-fade-bg")
    updateTheme()
    return
  }

  if (themeTimer) window.clearTimeout(themeTimer)
  root.style.setProperty("--theme-fade-bg", getComputedStyle(document.body).backgroundColor)
  root.classList.add("theme-transition")
  requestAnimationFrame(() => {
    updateTheme()
    themeTimer = window.setTimeout(() => {
      root.classList.remove("theme-transition")
      root.style.removeProperty("--theme-fade-bg")
      themeTimer = undefined
    }, THEME_TRANSITION_MS)
  })
}

export function initTheme() {
  if (themeInitialized) return
  themeInitialized = true
  applyTheme(getInitialTheme(), false, false)

  const media = window.matchMedia?.("(prefers-color-scheme: dark)")
  media?.addEventListener("change", (event) => {
    if (readStoredTheme() === null) {
      applyTheme(event.matches, false, false)
    }
  })

  window.addEventListener("storage", (event) => {
    if (event.key === THEME_STORAGE_KEY) {
      applyTheme(getInitialTheme(), false, false)
    }
  })
}

export function useTheme() {
  const [darkMode, setDarkModeState] = React.useState(getInitialTheme)

  React.useEffect(() => {
    setDarkModeState(getInitialTheme())
    const handleChange = (event: Event) => {
      setDarkModeState(Boolean((event as CustomEvent<boolean>).detail))
    }
    window.addEventListener(THEME_CHANGE_EVENT, handleChange)
    return () => window.removeEventListener(THEME_CHANGE_EVENT, handleChange)
  }, [])

  const setDarkMode = React.useCallback((next: boolean) => {
    applyTheme(next, true, true)
  }, [])

  const toggleTheme = React.useCallback(() => {
    applyTheme(!getInitialTheme(), true, true)
  }, [])

  return { darkMode, setDarkMode, toggleTheme }
}
