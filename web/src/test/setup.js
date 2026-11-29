import '@testing-library/jest-dom'

// Mock IntersectionObserver (needed for components using scroll/visibility detection)
class MockIntersectionObserver {
  constructor(callback) {
    this.callback = callback
  }

  observe() {
    // No-op
  }

  unobserve() {
    // No-op
  }

  disconnect() {
    // No-op
  }

  // Helper method to trigger intersection changes in tests
  triggerIntersection(entries) {
    this.callback(entries, this)
  }
}

global.IntersectionObserver = MockIntersectionObserver

// Mock matchMedia (needed for responsive components)
Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: (query) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {}, // deprecated
    removeListener: () => {}, // deprecated
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => {},
  }),
})

// Mock ResizeObserver (needed for components using size detection)
class MockResizeObserver {
  constructor(callback) {
    this.callback = callback
  }

  observe() {
    // No-op
  }

  unobserve() {
    // No-op
  }

  disconnect() {
    // No-op
  }
}

global.ResizeObserver = MockResizeObserver

// Mock scrollTo for components that manipulate scroll position
window.scrollTo = () => {}

// Mock localStorage with actual storage functionality
const createLocalStorageMock = () => {
  let store = {}
  return {
    getItem: (key) => store[key] || null,
    setItem: (key, value) => {
      store[key] = value
    },
    removeItem: (key) => {
      delete store[key]
    },
    clear: () => {
      store = {}
    },
    get length() {
      return Object.keys(store).length
    },
    key: (index) => Object.keys(store)[index] || null,
  }
}

Object.defineProperty(window, 'localStorage', {
  value: createLocalStorageMock(),
  writable: true,
})

// Mock URL.createObjectURL and URL.revokeObjectURL (needed for file handling)
URL.createObjectURL = () => 'blob:mock-url'
URL.revokeObjectURL = () => {}

// Mock canvas context lookup (jsdom has no canvas backend, so a real call emits
// a "not implemented" notice; chart code already handles a missing context)
HTMLCanvasElement.prototype.getContext = () => null
