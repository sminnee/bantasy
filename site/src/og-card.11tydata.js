// The card page is for the og.png screenshot only: build it under
// `eleventy --serve`, and leave it out of the built site.
export default {
  eleventyComputed: {
    permalink: (data) => (data.eleventy.env.runMode === "serve" ? "/og-card.html" : false),
  },
};
