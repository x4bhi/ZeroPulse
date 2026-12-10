import { useEffect, useRef } from 'react'
import * as echarts from 'echarts'

interface EChartBoxProps {
  option: echarts.EChartsCoreOption
  className?: string
  onPointClick?: (params: unknown) => void
}

export function EChartBox({ option, className = 'h-56 w-full', onPointClick }: EChartBoxProps) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const chartRef = useRef<echarts.ECharts | null>(null)

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const chart = echarts.init(el, undefined, { renderer: 'canvas' })
    chartRef.current = chart

    const ro = new ResizeObserver(() => {
      chart.resize()
    })
    ro.observe(el)

    return () => {
      ro.disconnect()
      chart.dispose()
      chartRef.current = null
    }
  }, [])

  useEffect(() => {
    const chart = chartRef.current
    if (!chart) return
    chart.setOption(option, { notMerge: true })
  }, [option])

  useEffect(() => {
    const chart = chartRef.current
    if (!chart || !onPointClick) return
    chart.off('click')
    chart.on('click', onPointClick)
    return () => {
      chart.off('click')
    }
  }, [onPointClick])

  return <div ref={containerRef} className={className} />
}
