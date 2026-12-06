import starlight from '@astrojs/starlight'
import { defineConfig } from 'astro/config'

export default defineConfig({
  site: 'https://calghar.github.io',
  base: '/HARIS',
  trailingSlash: 'always',
  output: 'static',
  integrations: [
    starlight({
      title: 'HARIS',
      favicon: '/favicon.png',
      description: 'Documentation for the HARIS web application security audit framework.',
      customCss: ['./src/site.css'],
      routeMiddleware: './src/routeData.ts',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/calghar/HARIS' }],
      sidebar: [
        {
          label: 'Getting started',
          items: ['explanation/authorized-use', 'tutorials/first-look'],
        },
        {
          label: 'Concepts',
          items: ['explanation/overview', 'explanation/reading-reports', 'explanation/benchmarks'],
        },
        {
          label: 'Guides',
          items: ['how-to/install', 'how-to/dashboard', 'how-to/troubleshooting'],
        },
        {
          label: 'Reference',
          items: ['reference/cli', 'reference/configuration'],
        },
      ],
    }),
  ],
})
