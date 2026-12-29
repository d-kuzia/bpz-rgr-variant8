-- Pandoc Lua filter: full-grid (bordered) tables + breakable inline code.

-- 1) Inline code: escape for LaTeX and insert zero-width breakpoints so long
--    paths/URLs in code never run past the margin (works in prose and cells).
local function escape(s)
  s = s:gsub('\\', '\\textbackslash{}')
  s = s:gsub('([#%$%%&_{}])', '\\%1')
  s = s:gsub('~', '\\textasciitilde{}')
  s = s:gsub('%^', '\\textasciicircum{}')
  return s
end

function Str(el)
  if el.text:match('^https?://') then
    return pandoc.RawInline('latex', '\\url{' .. el.text .. '}')
  end
end

function Code(el)
  local BRK = '\001'
  local s = el.text:gsub('([/:._%-])', '%1' .. BRK)   -- break after path separators
  s = s:gsub('([a-z0-9])([A-Z])', '%1' .. BRK .. '%2') -- break camelCase (UploadValidator)
  s = escape(s)
  s = s:gsub('\001', '\\discretionary{}{}{}')
  return pandoc.RawInline('latex', '\\texttt{' .. s .. '}')
end

-- 1b) Figures: non-floating, centered, caption below (DSTU, kept in place).
function Figure(el)
  local src
  for _, blk in ipairs(el.content) do
    pandoc.walk_block(blk, { Image = function(i) if not src then src = i.src end end })
  end
  if not src then return nil end
  local cap = escape(pandoc.utils.stringify(el.caption.long))
  local tex = '\\begin{center}\n'
    .. '\\includegraphics[width=0.92\\linewidth,height=0.42\\textheight,keepaspectratio]{' .. src .. '}\\\\[3pt]\n'
    .. '{\\small ' .. cap .. '}\n'
    .. '\\end{center}'
  return pandoc.RawBlock('latex', tex)
end

-- 2) Tables: render as full-grid longtable with proportional p{} columns.
local function cell_to_latex(cell)
  local doc = pandoc.Pandoc(cell.contents)
  local s = pandoc.write(doc, 'latex')
  s = s:gsub('%s+$', ''):gsub('^%s+', ''):gsub('\n', ' ')
  return s
end

local function text_len(cell)
  local s = pandoc.utils.stringify(cell.contents)
  return math.max(2, (utf8.len(s) or #s))
end

function Table(el)
  local ncol = #el.colspecs
  if ncol == 0 then return nil end

  local header_rows = el.head.rows
  local body_rows = {}
  for _, b in ipairs(el.bodies) do
    for _, r in ipairs(b.body) do body_rows[#body_rows + 1] = r end
  end

  -- column widths from capped max text length
  local maxlen = {}
  for i = 1, ncol do maxlen[i] = 2 end
  local function scan(rws)
    for _, r in ipairs(rws) do
      for i, c in ipairs(r.cells) do
        if i <= ncol then
          local l = text_len(c)
          if l > maxlen[i] then maxlen[i] = l end
        end
      end
    end
  end
  scan(header_rows); scan(body_rows)
  local total = 0
  for i = 1, ncol do
    if maxlen[i] > 38 then maxlen[i] = 38 end
    total = total + maxlen[i]
  end

  local spec = '|'
  for i = 1, ncol do
    local w = maxlen[i] / total
    spec = spec .. string.format(
      '>{\\RaggedRight\\arraybackslash}p{%.4f\\dimexpr\\linewidth-%d\\tabcolsep-%d\\arrayrulewidth\\relax}|',
      w, 2 * ncol, ncol + 1)
  end

  local function render_row(r, bold)
    local cells = {}
    for i = 1, ncol do
      local c = r.cells[i]
      local s = c and cell_to_latex(c) or ''
      if bold and s ~= '' then s = '\\textbf{' .. s .. '}' end
      if s ~= '' then s = '\\hspace{0pt}' .. s end  -- let leading word hyphenate
      cells[#cells + 1] = s
    end
    return table.concat(cells, ' & ') .. ' \\\\ \\hline'
  end

  local out = { '\\begin{longtable}{' .. spec .. '}', '\\hline' }
  for _, r in ipairs(header_rows) do out[#out + 1] = render_row(r, true) end
  out[#out + 1] = '\\endhead'
  for _, r in ipairs(body_rows) do out[#out + 1] = render_row(r, false) end
  out[#out + 1] = '\\end{longtable}'
  return pandoc.RawBlock('latex', table.concat(out, '\n'))
end
