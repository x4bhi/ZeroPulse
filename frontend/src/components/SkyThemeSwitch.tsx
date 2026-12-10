import { useEffect, useRef, useState } from 'react'
import {
  applyThemeWithTransition,
  useThemeMode,
} from '@/components/boardui/application/theme/theme-toggle'

export function SkyThemeSwitch() {
  const theme = useThemeMode()
  const isDark = theme === 'dark'
  const [visualDark, setVisualDark] = useState(isDark)
  const labelRef = useRef<HTMLLabelElement | null>(null)
  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    setVisualDark(isDark)
  }, [isDark])

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current)
    }
  }, [])

  return (
    <div className="zp-sky-switch shrink-0">
      <label
        ref={labelRef}
        className="switch"
        title={visualDark ? 'Dark mode — click to switch to Light mode' : 'Light mode — click to switch to Dark mode'}
      >
        <input
          className="zp-sky-input"
          type="checkbox"
          role="switch"
          checked={visualDark}
          aria-checked={visualDark}
          aria-label={visualDark ? 'Use light mode' : 'Use dark mode'}
          onChange={(e) => {
            const nextDark = e.target.checked
            setVisualDark(nextDark)
            if (timerRef.current !== null) window.clearTimeout(timerRef.current)
            const rect = labelRef.current?.getBoundingClientRect()
            const origin = rect
              ? {
                  x: nextDark ? rect.right - 17 : rect.left + 17,
                  y: rect.top + rect.height / 2,
                }
              : null
            timerRef.current = window.setTimeout(() => {
              timerRef.current = null
              void applyThemeWithTransition(nextDark ? 'dark' : 'light', {
                origin,
                element: labelRef.current,
                duration: 620,
              })
            }, 90)
          }}
        />
        <div className="slider round">
          <div className="slider-night" aria-hidden="true" />
          <div className="clouds" aria-hidden="true">
            <svg className="cloud-dark zp-cloud-1" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <svg className="cloud-dark zp-cloud-2" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <svg className="cloud-dark zp-cloud-3" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <svg className="cloud-light zp-cloud-4" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <svg className="cloud-light zp-cloud-5" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <svg className="cloud-light zp-cloud-6" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
          </div>
          <div className="sun-moon" aria-hidden="true">
            <svg className="light-ray zp-light-ray-1" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <svg className="light-ray zp-light-ray-2" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <svg className="light-ray zp-light-ray-3" viewBox="0 0 100 100">
              <circle cx={50} cy={50} r={50} />
            </svg>
            <span className="sun-moon-spin">
              <span className="orb-sun" />
              <span className="orb-moon">
                <svg className="moon-dot zp-moon-dot-1" viewBox="0 0 100 100">
                  <circle cx={50} cy={50} r={50} />
                </svg>
                <svg className="moon-dot zp-moon-dot-2" viewBox="0 0 100 100">
                  <circle cx={50} cy={50} r={50} />
                </svg>
                <svg className="moon-dot zp-moon-dot-3" viewBox="0 0 100 100">
                  <circle cx={50} cy={50} r={50} />
                </svg>
              </span>
            </span>
          </div>
          <div className="stars" aria-hidden="true">
            <svg className="star zp-star-1" viewBox="0 0 20 20">
              <path d="M 0 10 C 10 10,10 10 ,0 10 C 10 10 , 10 10 , 10 20 C 10 10 , 10 10 , 20 10 C 10 10 , 10 10 , 10 0 C 10 10,10 10 ,0 10 Z" />
            </svg>
            <svg className="star zp-star-2" viewBox="0 0 20 20">
              <path d="M 0 10 C 10 10,10 10 ,0 10 C 10 10 , 10 10 , 10 20 C 10 10 , 10 10 , 20 10 C 10 10 , 10 10 , 10 0 C 10 10,10 10 ,0 10 Z" />
            </svg>
            <svg className="star zp-star-3" viewBox="0 0 20 20">
              <path d="M 0 10 C 10 10,10 10 ,0 10 C 10 10 , 10 10 , 10 20 C 10 10 , 10 10 , 20 10 C 10 10 , 10 10 , 10 0 C 10 10,10 10 ,0 10 Z" />
            </svg>
            <svg className="star zp-star-4" viewBox="0 0 20 20">
              <path d="M 0 10 C 10 10,10 10 ,0 10 C 10 10 , 10 10 , 10 20 C 10 10 , 10 10 , 20 10 C 10 10 , 10 10 , 10 0 C 10 10,10 10 ,0 10 Z" />
            </svg>
          </div>
        </div>
      </label>
    </div>
  )
}
