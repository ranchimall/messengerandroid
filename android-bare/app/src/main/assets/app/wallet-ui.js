'use strict';


// Wallet screen: renders the local wallet service exposed by the Bare bridge.

(function () {
  if (typeof window === 'undefined') return

  const overlay = document.getElementById('wallet_page')
  if (!overlay) return

  const els = {
    status: document.getElementById('wallet_status'),
    loading: document.getElementById('wallet_loading'),
    error: document.getElementById('wallet_error'),
    content: document.getElementById('wallet_content'),
    holder: document.getElementById('wallet_holder'),
    switcher: document.getElementById('wallet_switcher'),
    balance: document.getElementById('wallet_balance'),
    asset: document.getElementById('wallet_asset'),
    supply: document.getElementById('wallet_supply'),
    history: document.getElementById('wallet_history'),
    issueForm: document.getElementById('wallet_issue_form'),
    amount: document.getElementById('wallet_amount'),
    createForm: document.getElementById('wallet_create_form'),
    close: document.getElementById('wallet_close'),
    refresh: document.getElementById('wallet_refresh'),
    adminTools: document.getElementById('wallet_admin_tools'),
    inviteCode: document.getElementById('wallet_invite_code'),
    copyInvite: document.getElementById('wallet_copy_invite'),
    inviteExpiry: document.getElementById('wallet_invite_expiry'),
    makeInvite: document.getElementById('wallet_make_invite'),
    joinInput: document.getElementById('wallet_join_input'),
    approveButton: document.getElementById('wallet_approve_button'),
    sendBox: document.getElementById('wallet_send_box'),
    sendTo: document.getElementById('wallet_send_to'),
    sendAmount: document.getElementById('wallet_send_amount'),
    sendButton: document.getElementById('wallet_send_button'),
    members: document.getElementById('wallet_members'),
    inviteInput: document.getElementById('wallet_invite_input'),
    joinButton: document.getElementById('wallet_join_button'),
    checkButton: document.getElementById('wallet_check_button'),
    requestBox: document.getElementById('wallet_request_box'),
    joinCodeBox: document.getElementById('wallet_join_code_box'),
    joinCode: document.getElementById('wallet_join_code'),
    joinCodeInput: document.getElementById('wallet_join_code_input'),
    fetchCode: document.getElementById('wallet_fetch_code'),
    addHolder: document.getElementById('wallet_add_holder'),
    addHolderId: document.getElementById('wallet_add_holder_id'),
    addRole: document.getElementById('wallet_add_role'),
    addStatus: document.getElementById('wallet_add_status'),
    requestCode: document.getElementById('wallet_request_code'),
    copyRequest: document.getElementById('wallet_copy_request')
  }

  let wallets = []
  let current = null
  let viewMode = 'auto'
  let forceOverviewAfterLoad = true
  const overviewLoading = new Set()
  let nextWalletId = null
  let createdWalletId = null
  let state = null
  let busy = false
  let syncTimer = null
  let role = 'holder'
  let adminId = null
  let needsInvite = false
  let bridgeWait = null
  let statusTimer = null
  let walletAuthRetryAt = 0
  let selectedRecipient = null
  const lookupCache = new Map()
  let lookupInFlight = null

  const CACHE_KEY = 'ranchimall-wallet-cache-v2'
  const TX_ICONS = {
    sent: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7 17 17 7"/><path d="M8 7h9v9"/></svg>',
    received: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 7 7 17"/><path d="M16 17H7V8"/></svg>',
    issued: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3 2.7 5.5 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.8 1-6.1L3.2 9.4l6.1-.9L12 3Z"/></svg>',
    member: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 20v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><path d="M19 8v6M16 11h6"/></svg>',
    other: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="8"/></svg>'
  }

  function toast (message, kind = 'success') {
    try {
      if (typeof notify === 'function') {
        notify(message, kind)
        return
      }
    } catch {}
    setStatus(message || '')
  }

  function showError (message) {
    const text = message || 'Something went wrong'
    try {
      if (typeof notify === 'function') {
        notify(text, 'error')
        return
      }
    } catch {}
    els.error.textContent = text
    els.error.classList.remove('hidden')
  }

  function clearError () {
    els.error.classList.add('hidden')
  }

  function setLoading (text) {
    els.loading.textContent = text
    els.loading.classList.remove('hidden')
    els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.add('hidden')
  }

  function setStatus (text) {
    if (statusTimer) { clearTimeout(statusTimer); statusTimer = null }
    if (!els.status) return
    if (!text) {
      els.status.classList.add('hidden')
      els.status.textContent = ''
      return
    }
    els.status.textContent = text
    els.status.classList.remove('hidden')
    statusTimer = setTimeout(() => {
      statusTimer = null
      els.status.classList.add('hidden')
      els.status.textContent = ''
    }, 6000)
  }

  function progressMessage (step) {
    if (!step || typeof step !== 'string') return ''
    if (step.startsWith('admin-handoff-')) return ''
    if (step === 'join:start') return 'Joining token — syncing…'
    if (step.startsWith('open:') || step.startsWith('openMeta:') || step === 'state:start') return 'Sync started — opening token…'
    if (step === 'state:update' || step === 'state:updated' || step === 'state:members' || step === 'state:balance' || step === 'state:supply' || step === 'state:history') return 'Sync in progress — loading token data…'
    if (step === 'state:history-done' || step === 'state:returning') return 'Sync finished on this phone'
    if (step === 'send:transfer' || step.startsWith('transfer:')) return 'Transfer started — syncing with the network…'
    if (step === 'send:done') return 'Transfer done on this phone — syncing to others'
    if (step === 'bridge:state-got' || step === 'bridge:state-sent') return 'Syncing token…'
    return ''
  }

  function showProgress (step) {
    const text = progressMessage(step)
    if (text) setStatus(text)
  }

  function cacheKey () {
    return CACHE_KEY + ':' + ((window.rmp2p && window.rmp2p.floID) || 'anon')
  }

  function saveCache () {
    try {
      localStorage.setItem(cacheKey(), JSON.stringify({
        wallets, role, adminId, needsInvite,
        currentId: current ? current.id : null,
        state,
        requestCode: els.requestCode ? els.requestCode.value : ''
      }))
    } catch {}
  }

  function readCache () {
    try {
      const raw = localStorage.getItem(cacheKey())
      return raw ? JSON.parse(raw) : null
    } catch { return null }
  }

  const PENDING_KEY = 'ranchimall-wallet-pending-v2'
  const ADD_PENDING_KEY = 'ranchimall-wallet-add-pending-v1'

  function saveAddPending (value) {
    try { localStorage.setItem(ADD_PENDING_KEY, JSON.stringify(value)) } catch {}
  }

  function readAddPending () {
    try {
      const value = JSON.parse(localStorage.getItem(ADD_PENDING_KEY) || 'null')
      if (!value || Date.now() - Number(value.at || 0) > 10 * 60 * 1000) return null
      const me = window.rmp2p && window.rmp2p.floID
      if (value.owner && me && value.owner !== me) return null
      return value
    } catch { return null }
  }

  function clearAddPending () {
    try { localStorage.removeItem(ADD_PENDING_KEY) } catch {}
  }

  function savePending (value) {
    try {
      let list = []
      try { list = JSON.parse(localStorage.getItem(PENDING_KEY)) || [] } catch {}
      list = list.filter((item) => item.id !== value.id)
      list.push(value)
      localStorage.setItem(PENDING_KEY, JSON.stringify(list))
    } catch {}
  }

  function readPending (id) {
    try {
      const me = window.rmp2p && window.rmp2p.floID
      const list = JSON.parse(localStorage.getItem(PENDING_KEY) || '[]')
        .filter((item) => !item.account || item.account === me)
      if (id) return list.find((item) => item.id === id) || null
      return list[list.length - 1] || null
    } catch { return null }
  }

  function walletCacheKey (id) { return 'ranchimall-wallet-state-' + id }

  function readWalletCache (id) {
    try {
      const raw = localStorage.getItem(walletCacheKey(id))
      return raw ? JSON.parse(raw) : null
    } catch { return null }
  }

  function writeWalletCache (st) {
    if (!st || !st.id) return
    try { localStorage.setItem(walletCacheKey(st.id), JSON.stringify({ ...st, _at: Date.now() })) } catch {}
  }

  function rememberWallet (st) {
    if (!st || !st.id) return
    let wallet = wallets.find((item) => item.id === st.id)
    if (!wallet) {
      wallet = { id: st.id, name: st.name || 'Token', assetId: st.assetId || '', key: st.id }
      wallets.push(wallet)
    } else {
      wallet.name = st.name || wallet.name
      wallet.assetId = st.assetId || wallet.assetId
    }
    current = wallet
    renderSwitcher()
  }

  function money (n) {
    const raw = String(n === undefined || n === null ? 0 : n).trim()
    if (!/^-?\d+$/.test(raw)) {
      const num = Number(n || 0)
      return Number.isFinite(num) ? num.toLocaleString() : '0'
    }
    const negative = raw.startsWith('-')
    const digits = negative ? raw.slice(1) : raw
    return (negative ? '-' : '') + digits.replace(/\B(?=(\d{3})+(?!\d))/g, ',')
  }

  function decimalsOf (w) {
    const n = Number(w && w.decimals)
    return Number.isInteger(n) && n >= 0 && n <= 18 ? n : 0
  }

  function formatCredits (n, decimals) {
    const d = decimalsOf({ decimals })
    if (!d) return money(n)
    let value = String(n === undefined || n === null ? 0 : n).trim()
    if (!/^-?\d+$/.test(value)) return money(n)
    const negative = value.startsWith('-')
    if (negative) value = value.slice(1)
    value = value.padStart(d + 1, '0')
    const whole = value.slice(0, -d)
    const frac = value.slice(-d)
    return (negative ? '-' : '') + money(whole) + '.' + frac
  }

  function compactCredits (n, decimals) {
    const d = decimalsOf({ decimals })
    const raw = String(n === undefined || n === null ? 0 : n).trim()
    if (!/^-?\d+$/.test(raw)) return money(n)
    const negative = raw.startsWith('-')
    const digits = (negative ? raw.slice(1) : raw).padStart(d + 1, '0')
    const whole = (digits.slice(0, -d) || '0').replace(/^0+/, '') || '0'
    for (const [power, suffix] of [[12, 'T'], [9, 'B'], [6, 'M'], [3, 'K']]) {
      if (whole.length > power) {
        const cut = whole.length - power
        const lead = whole.slice(0, cut)
        const rest = whole.slice(cut).replace(/0+$/, '').slice(0, 2).replace(/0+$/, '')
        const short = rest ? lead + '.' + rest : lead
        return (negative ? '-' : '') + short.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + suffix
      }
    }
    return formatCredits(raw, d)
  }

  function parseCredits (raw, decimals) {
    const d = decimalsOf({ decimals })
    const text = String(raw === undefined || raw === null ? '' : raw).trim()
    if (!/^\d+(\.\d+)?$/.test(text)) return null
    const parts = text.split('.')
    const frac = parts[1] || ''
    if (d === 0) {
      if (frac.length) return null
    } else if (frac.length > d) {
      return null
    }
    try {
      const base = 10n ** BigInt(d)
      const units = BigInt(parts[0]) * base + BigInt(frac ? frac.padEnd(d, '0') : '0')
      return units > 0n ? units.toString() : null
    } catch { return null }
  }

  function renderSwitcher () {
    if (!els.switcher) return
    els.switcher.innerHTML = ''
    for (const wallet of wallets) {
      const button = document.createElement('button')
      button.className = 'wallet-chip' + (current && wallet.id === current.id ? ' active' : '')
      button.textContent = wallet.name
      button.onclick = () => selectWallet(wallet.id)
      els.switcher.appendChild(button)
    }
  }

  function isIssuer () {
    return role === 'issuer' || (state && state.role === 'issuer')
  }

  function canAllocate () {
    const currentRole = (state && state.role) || (role === 'issuer' ? 'issuer' : 'holder')
    return currentRole === 'issuer' || currentRole === 'allocator'
  }

  function walletRoleName (wallet, cached) {
    const r = (cached && cached.role) || (wallet && wallet.role) || role
    if (r === 'issuer') return 'Issuer'
    if (r === 'allocator') return 'Allocator'
    return 'Holder'
  }

  function renderMembers () {
    const members = (state && state.members) || []
    const issuer = members.find((m) => m.role === 'issuer') || members.find((m) => m.account === adminId)
    const issuerId = document.getElementById('wallet_issuer_id')
    if (issuerId) issuerId.textContent = issuer ? issuer.account : (adminId || '')

    if (els.sendButton) {
      els.sendButton.disabled = false
      els.sendButton.textContent = 'Review send'
    }
  }

  let holderPageFromHolders = false
  let holderPageAccount = null

  function walletHolders () {
    return ((state && state.members) || []).filter((m) => m.role === 'holder' || m.role === 'allocator')
  }

  function renderIssuerHolders () {
    const admin = isIssuer()
    const button = document.getElementById('wallet_holders_button')
    if (button) button.classList.toggle('hidden', !admin)
    if (!admin) return
    const holders = walletHolders()
    const buttonCount = document.getElementById('wallet_holders_button_count')
    if (buttonCount) buttonCount.textContent = String(holders.length)
    const page = document.getElementById('wallet_holders_page')
    if (page && !page.classList.contains('hidden')) renderHoldersPage()
  }

  function renderHoldersPage () {
    const list = document.getElementById('wallet_holder_list')
    if (!list) return
    const holders = walletHolders()
    const holdersCount = document.getElementById('wallet_holders_count')
    if (holdersCount) holdersCount.textContent = holders.length + (holders.length === 1 ? ' member' : ' members')
    const query = (document.getElementById('wallet_holders_search')?.value || '').trim().toLowerCase()
    const shown = holders.filter((h) => !query || String(h.account || '').toLowerCase().includes(query))
    list.innerHTML = ''
    if (!shown.length) {
      const empty = document.createElement('div')
      empty.className = 'wallet-overview-empty'
      empty.textContent = holders.length ? 'No member matches your search.' : 'No members added yet.'
      list.appendChild(empty)
      return
    }
    for (const holder of shown) {
      const item = document.createElement('button')
      item.type = 'button'
      item.className = 'wallet-holder-item'
      item.innerHTML = `
        <span class="wallet-holder-avatar"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></span>
        <span class="wallet-holder-item__main">
          <span class="wallet-holder-item__label"></span>
          <span class="wallet-holder-item__id"></span>
        </span>
        <span class="wallet-holder-item__arrow">›</span>
      `
      item.querySelector('.wallet-holder-item__label').textContent = roleLabel(holder)
      item.querySelector('.wallet-holder-item__id').textContent = holder.account
      item.addEventListener('click', () => {
        holderPageFromHolders = true
        openHolderPage(holder.account)
      })
      list.appendChild(item)
    }
  }

  function openHoldersPage () {
    const page = document.getElementById('wallet_holders_page')
    if (!page) return
    for (const id of ['wallet_holder_page', 'wallet_history_page', 'wallet_overview', 'wallet_create_screen']) {
      const el = document.getElementById(id)
      if (el) el.classList.add('hidden')
    }
    els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.add('hidden')
    if (els.loading) els.loading.classList.add('hidden')
    page.classList.remove('hidden')
    renderHoldersPage()
    resetWalletScroll()
    updateWalletBack()
  }

  function closeHoldersPage () {
    const page = document.getElementById('wallet_holders_page')
    if (page) page.classList.add('hidden')
    showDetail()
  }

  function openHolderPage (account) {
    const page = document.getElementById('wallet_holder_page')
    if (!page) return
    for (const id of ['wallet_holders_page', 'wallet_history_page', 'wallet_overview', 'wallet_create_screen']) {
      const el = document.getElementById(id)
      if (el) el.classList.add('hidden')
    }
    els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.add('hidden')
    if (els.loading) els.loading.classList.add('hidden')
    const idEl = document.getElementById('wallet_holder_page_id')
    if (idEl) idEl.textContent = account
    holderPageAccount = account
    const member = ((state && state.members) || []).find((m) => m.account === account)
    const roleButton = document.getElementById('wallet_holder_role_button')
    if (roleButton) {
      const canManage = isIssuer() && member && member.role !== 'issuer'
      roleButton.classList.toggle('hidden', !canManage)
      if (canManage) roleButton.textContent = member.role === 'allocator' ? 'Make holder' : 'Make allocator'
    }
    const list = (state.history || []).filter((tx) =>
      tx.from === account || tx.to === account || tx.account === account)
    renderHistoryRows(document.getElementById('wallet_holder_history'), list)
    page.classList.remove('hidden')
    resetWalletScroll()
    updateWalletBack()
  }

  async function changeHolderRole () {
    if (!current || !holderPageAccount || busy) return
    const account = holderPageAccount
    const walletId = current.id
    const member = ((state && state.members) || []).find((m) => m.account === account)
    if (!member || member.role === 'issuer') return
    const nextRole = member.role === 'allocator' ? 'holder' : 'allocator'
    busy = true
    showLoading('Updating role…', nextRole === 'allocator' ? 'Allowing credits issuance' : 'Returning the member to holder')
    try {
      await window.rmp2p.wallet.setRole(walletId, account, nextRole)
      const request = isIssuer()
        ? window.rmp2p.wallet.state(walletId)
        : window.rmp2p.wallet.stateByKey(walletId, current.assetId || '', current.name, current.writerKey, current.writerSecret)
      const fresh = await Promise.race([
        request,
        new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 20000))
      ])
      if (current && current.id === walletId && fresh) {
        state = fresh
        writeWalletCache(fresh)
        saveCache()
        render()
        openHolderPage(account)
      }
      toast(nextRole === 'allocator' ? 'Allocator access granted' : 'Role updated')
    } catch (err) {
      toast(err.message || 'Could not update the role')
    } finally {
      busy = false
      hideLoading()
    }
  }

  function closeHolderPage () {
    const page = document.getElementById('wallet_holder_page')
    if (page) page.classList.add('hidden')
    if (holderPageFromHolders) {
      holderPageFromHolders = false
      const holdersPage = document.getElementById('wallet_holders_page')
      if (holdersPage) {
        els.content.classList.add('hidden')
        holdersPage.classList.remove('hidden')
        renderHoldersPage()
        resetWalletScroll()
        updateWalletBack()
        return
      }
    }
    showDetail()
  }

  function historyDate (tx) {
    const ts = txTimeValue(tx)
    if (!ts) return 'Earlier'
    const date = new Date(ts)
    const today = new Date()
    const startToday = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime()
    const startDate = new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime()
    if (startDate === startToday) return 'Today'
    if (startDate === startToday - 86400000) return 'Yesterday'
    return date.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
  }

  function visibleHistory (history) {
    return (history || []).filter((tx) => tx && tx.type !== 'ADD_MEMBER' && tx.type !== 'ADD_WRITER')
  }

  function renderHistoryRows (container, history, limit) {
    if (!container) return
    container.innerHTML = ''
    const icon = TX_ICONS
    const list = visibleHistory(history).slice().sort((a, b) => {
      const ta = txTimeValue(a) || 0
      const tb = txTimeValue(b) || 0
      return tb - ta
    })
    const shown = limit ? list.slice(0, limit) : list
    let group = ''
    for (const tx of shown) {
      const nextGroup = historyDate(tx)
      if (nextGroup !== group) {
        group = nextGroup
        const heading = document.createElement('div')
        heading.className = 'wallet-tx__group'
        heading.textContent = group
        container.appendChild(heading)
      }
      const row = document.createElement('div')
      let kind = 'other'
      let label = tx.type || 'Transaction'
      let signed = ''
      if (tx.type === 'TRANSFER') {
        if (tx.from === state.account) { kind = 'sent'; label = 'Sent'; signed = '−' }
        else { kind = 'received'; label = 'Received'; signed = '+' }
      } else if (tx.type === 'ISSUE') {
        kind = 'issued'; label = 'Issued'; signed = '+'
      } else if (tx.type === 'ADD_MEMBER') {
        kind = 'member'; label = tx.role === 'allocator' ? 'Allocator added' : 'Holder added'
      } else if (tx.type === 'SET_ROLE') {
        kind = 'member'; label = tx.role === 'allocator' ? 'Made allocator' : 'Made holder'
      } else if (tx.type === 'ADD_WRITER') {
        kind = 'member'; label = 'Writer added'
      }
      const status = tx.status || 'accepted'
      const statusClass = status === 'rejected' ? ' wallet-tx__status--rejected'
        : status === 'failed' ? ' wallet-tx__status--failed'
        : status === 'pending' ? ' wallet-tx__status--pending' : ''
      row.className = 'wallet-tx wallet-tx--' + kind
      const isHolderAdded = tx.type === 'ADD_MEMBER' || tx.type === 'SET_ROLE'
      const subline = isHolderAdded
        ? `<div class="wallet-tx__id">${escapeText(tx.account || '')}</div>`
        : `<div class="wallet-tx__status${statusClass}">${escapeText(status)}</div>`
      const amountHtml = isHolderAdded
        ? ''
        : `<div class="wallet-tx__amount${signed === '+' ? ' wallet-tx__amount--in' : kind === 'sent' ? ' wallet-tx__amount--out' : ''}">
          ${tx.amount ? signed + formatCredits(tx.amount, decimalsOf(state)) : '—'}
        </div>`
      row.innerHTML = `
        <div class="wallet-tx__icon">${icon[kind] || icon.other}</div>
        <div class="wallet-tx__main">
          <div class="wallet-tx__type">${escapeText(label)}</div>
          ${subline}
        </div>
        ${amountHtml}
      `
      row.addEventListener('click', () => openTxDetail(tx, label, kind, signed))
      container.appendChild(row)
    }
  }

  function render () {
    if (!state) return
    if (!current && wallets.length) {
      current = wallets.find((w) => w.id === state.id) || wallets[0]
    }
    els.loading.classList.add('hidden')
    els.holder.classList.add('hidden')
    els.content.classList.remove('hidden')
    const admin = isIssuer()
    const allocator = canAllocate()
    const others = (state.members || []).filter((m) => m.account !== state.account)
    const actionSend = document.getElementById('wallet_action_send')
    const actionIssue = document.getElementById('wallet_action_issue')
    const actionAdd = document.getElementById('wallet_action_add')
    if (actionSend) actionSend.classList.toggle('hidden', state.canWrite === false)
    if (actionIssue) actionIssue.classList.toggle('hidden', !allocator)
    if (actionAdd) actionAdd.classList.toggle('hidden', !admin)
    renderMembers()
    renderIssuerHolders()
    const addFailure = document.getElementById('wallet_add_failure')
    const pendingAdd = readAddPending()
    const addedAccount = (pendingAdd && pendingAdd.walletId === state.id && pendingAdd.account) ||
      ((els.addHolderId ? els.addHolderId.value : '').trim())
    if (addedAccount && (state.members || []).some((m) => m.account === addedAccount)) {
      if (pendingAdd && pendingAdd.walletId === state.id) clearAddPending()
      if (addFailure && !addFailure.classList.contains('hidden')) {
        hideLoading()
        showAddSuccess(addedAccount, (pendingAdd && pendingAdd.role) || (els.addRole && els.addRole.value) || 'holder')
      }
    }
    const sendToken = document.getElementById('wallet_send_token')
    if (sendToken) sendToken.textContent = 'Token: ' + (state.name || (current && current.name) || '') + (state.assetId ? ' (' + state.assetId + ')' : '')
    const roleNote = document.getElementById('wallet_role_note')
    if (roleNote) {
      roleNote.textContent = state.snapshotOnly
        ? 'Showing a synced token snapshot. Wait for the full token to sync before issuing or sending.'
        : state.role === 'allocator'
          ? 'You are an allocator of this token. You can issue credits and send to any FLO ID.'
          : admin
            ? 'You are the issuer of this token. You can issue credits and send to any FLO ID.'
            : (state.canWrite === false
              ? 'You can view this token. Write access is being set up.'
              : 'You are a holder of this token. You can send credits to any FLO ID.')
    }
    const myFlo = document.getElementById('wallet_my_flo')
    if (myFlo) myFlo.textContent = state.account || ''
    els.balance.textContent = formatCredits(state.balance, decimalsOf(state))
    const nameEl = document.getElementById('wallet_name_title')
    const assetEl = document.getElementById('wallet_asset_badge')
    if (nameEl) nameEl.textContent = state.name || 'Token'
    if (assetEl) assetEl.textContent = state.assetId || ''
    els.supply.textContent = formatCredits(state.supply, decimalsOf(state))
    const capNote = document.getElementById('wallet_cap_note')
    if (capNote) capNote.textContent = state.cap ? 'Max supply ' + formatCredits(state.cap, decimalsOf(state)) : ''
    els.history.innerHTML = ''

    const history = visibleHistory(state.history)
    if (!history.length) {
      const empty = document.createElement('div')
      empty.className = 'wallet-empty'
      empty.textContent = allocator ? 'No transactions yet. Issue some credits to start.' : 'No transactions yet.'
      els.history.appendChild(empty)
      return
    }

    renderHistoryRows(els.history, history, 10)
    const more = document.getElementById('wallet_history_more')
    if (more) more.classList.toggle('hidden', history.length <= 10)
  }

  let selectRetryTimer = null
  let selectSeq = 0

  function scheduleSelectRetry (id, delayMs = 5000) {
    if (selectRetryTimer) clearTimeout(selectRetryTimer)
    selectRetryTimer = setTimeout(() => {
      selectRetryTimer = null
      if (!current || current.id !== id || viewMode !== 'detail') return
      selectWallet(id, { isRetry: true })
    }, delayMs)
  }

  async function selectWallet (id, options = {}) {
    const wallet = wallets.find((w) => w.id === id)
    if (!wallet) return
    const isRetry = !!options.isRetry
    const seq = ++selectSeq
    if (selectRetryTimer) {
      clearTimeout(selectRetryTimer)
      selectRetryTimer = null
    }
    if (!isRetry) {
      viewMode = 'detail'
      showDetail()
      current = wallet
      renderSwitcher()
      const cached = readWalletCache(id)
      if (cached) {
        state = cached
        render()
        setStatus('')
      } else if (state && state.id === id) {
        render()
      } else {
        state = {
          id,
          name: wallet.name || 'Wallet',
          assetId: wallet.assetId || '',
          account: '',
          balance: '0',
          supply: '0',
          history: [],
          members: []
        }
        render()
        setStatus('')
      }
    }
    try {
      const request = isIssuer()
        ? window.rmp2p.wallet.state(id)
        : window.rmp2p.wallet.stateByKey(id, wallet.assetId || '', wallet.name, wallet.writerKey, wallet.writerSecret)
      const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 20000))
      const st = await Promise.race([request, timeout])
      if (seq !== selectSeq) return
      if (current && current.id === id) {
        state = st
        render()
        writeWalletCache(st)
        setStatus('')
        if (st && (st.snapshotOnly || st.canWrite === false || st.needsBackup)) {
          scheduleSelectRetry(id, 5000)
        }
      }
    } catch {
      if (seq !== selectSeq) return
      if (current && current.id === id) {
        setStatus('')
        if (!state || state.snapshotOnly || state.canWrite === false || state.needsBackup) {
          scheduleSelectRetry(id, 5000)
        }
      }
    }
  }

  function copyText (text, button) {
    if (!text) return
    const done = () => {
      if (!button) return
      if (button.classList && button.classList.contains('wallet-copy-button')) {
        button.classList.add('copied')
        setTimeout(() => { button.classList.remove('copied') }, 1200)
        return
      }
      const old = button.textContent
      button.textContent = 'Copied'
      setTimeout(() => { button.textContent = old }, 1500)
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => {
        if (els.requestCode) { els.requestCode.focus(); els.requestCode.select() }
      })
      return
    }
    try {
      const area = document.createElement('textarea')
      area.value = text
      document.body.appendChild(area)
      area.select()
      document.execCommand('copy')
      area.remove()
      done()
    } catch {}
  }

  let inviteExpiresAt = 0
  let inviteTimer = null

  function formatLeft (ms) {
    const total = Math.max(0, Math.ceil(ms / 1000))
    const m = Math.floor(total / 60)
    const s = String(total % 60).padStart(2, '0')
    return m + ':' + s
  }

  function startInviteCountdown () {
    if (inviteTimer) clearInterval(inviteTimer)
    const tick = () => {
      const left = inviteExpiresAt - Date.now()
      if (els.inviteExpiry) {
        els.inviteExpiry.textContent = left > 0
          ? 'Expires in ' + formatLeft(left)
          : 'Expired — generating a new link…'
      }
      if (left <= 0) {
        clearInterval(inviteTimer)
        inviteTimer = null
        refreshInvite()
      }
    }
    tick()
    inviteTimer = setInterval(tick, 1000)
  }

  function hexToBytes (hex) {
    const out = new Uint8Array(hex.length / 2)
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
    return out
  }

  function base64url (bytes) {
    let binary = ''
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  }

  function makeV2Code (keyHex, asset, exp) {
    if (typeof keyHex !== 'string' || !/^[0-9a-f]{64}$/i.test(keyHex)) throw new Error('invalid invite key')
    const key = hexToBytes(keyHex)
    const assetBytes = new TextEncoder().encode(asset || '')
    if (assetBytes.length > 255) throw new Error('asset id too long')
    exp = Number(exp)
    if (!Number.isInteger(exp) || exp < 0 || exp > 0xffffffff) throw new Error('invalid invite expiry')
    const bytes = new Uint8Array(32 + 4 + 1 + assetBytes.length)
    bytes.set(key, 0)
    bytes[32] = (exp >>> 24) & 255
    bytes[33] = (exp >>> 16) & 255
    bytes[34] = (exp >>> 8) & 255
    bytes[35] = exp & 255
    bytes[36] = assetBytes.length
    bytes.set(assetBytes, 37)
    return 'ranchimall-wallet:2:' + base64url(bytes)
  }

  function refreshInvite () {
    if (!isIssuer() || !state || !state.key) return
    const code = String(Math.floor(100000 + Math.random() * 900000))
    const expiresAt = Date.now() + 10 * 60 * 1000
    const link = 'https://ranchimall.github.io/messenger/wallet/?code=' + code +
      '&k=' + state.key +
      '&a=' + encodeURIComponent(state.assetId || '') +
      '&exp=' + expiresAt
    if (els.inviteCode) els.inviteCode.value = link
    inviteExpiresAt = expiresAt
    startInviteCountdown()
    clearError()
  }

  function makeInvite () {
    refreshInvite()
  }

  function copyInvite () {
    copyText(els.inviteCode ? els.inviteCode.value : '', els.copyInvite)
  }

  async function fetchJoinCode () {
    const code = (els.joinCodeInput.value || '').trim()
    if (!/^[0-9]{6}$/.test(code)) return showError('Enter the 6-digit code')
    clearError()
    setStatus('Looking up join request…')
    try {
      const res = await window.rmp2p.wallet.fetchCode(code)
      if (els.joinInput) els.joinInput.value = res.request
      setStatus('')
      toast('Join request loaded')
    } catch (err) { showError(err.message || String(err)) }
  }

  async function approveHolder () {
    if (!isIssuer()) return
    const code = els.joinInput.value.trim()
    if (!code) return showError('Paste the holder join request first')
    clearError()
    try {
      state = await window.rmp2p.wallet.approve(code)
      els.joinInput.value = ''
      render()
      writeWalletCache(state)
      saveCache()
    } catch (err) { showError(err.message || String(err)) }
  }

  function showLoading (title, text) {
    const overlay = document.getElementById('wallet_processing')
    const heading = document.getElementById('wallet_processing_title')
    const detail = document.getElementById('wallet_processing_text')
    if (heading) heading.textContent = title || ''
    if (detail) detail.textContent = text || ''
    if (overlay) overlay.classList.remove('hidden')
  }

  function hideLoading () {
    const overlay = document.getElementById('wallet_processing')
    if (overlay) overlay.classList.add('hidden')
  }

  function roleLabel (member) {
    if (!member) return 'Recipient'
    if (member.role === 'issuer') return 'Issuer'
    if (member.role === 'allocator') return 'Allocator'
    if (member.role === 'recipient') return 'Recipient'
    return 'Holder'
  }

  function isFloId (value) {
    return /^F[1-9A-HJ-NP-Za-km-z]{33}$/.test(String(value || '').trim())
  }

  function showSendRecipientInput () {
    const label = document.getElementById('wallet_send_to_label')
    if (label) label.classList.remove('hidden')
  }

  function hideSendRecipientInput () {
    const label = document.getElementById('wallet_send_to_label')
    if (label) label.classList.add('hidden')
  }

  function selectSendRecipient (member) {
    selectedRecipient = member
    if (els.sendTo) els.sendTo.value = member.account
    hideSendRecipientInput()
    const lookup = document.getElementById('wallet_send_lookup')
    if (!lookup) return
    lookup.innerHTML = ''
    const item = document.createElement('div')
    item.className = 'wallet-send-selected'
    item.innerHTML = '<div class="wallet-send-selected__main"><span class="wallet-send-match__role"></span><span class="wallet-send-match__id"></span></div><button class="wallet-send-change" type="button">Change</button>'
    item.querySelector('.wallet-send-match__role').textContent = roleLabel(member)
    item.querySelector('.wallet-send-match__id').textContent = member.account
    item.querySelector('.wallet-send-change').addEventListener('click', () => {
      selectedRecipient = null
      if (els.sendTo) { els.sendTo.value = ''; els.sendTo.focus() }
      showSendRecipientInput()
      lookup.innerHTML = ''
      lookup.classList.add('hidden')
    })
    lookup.appendChild(item)
    lookup.classList.remove('hidden')
    updateSendValidation(false)
  }

  function lookupSendRecipient () {
    const lookup = document.getElementById('wallet_send_lookup')
    if (!lookup || !state) return
    const query = (els.sendTo ? els.sendTo.value : '').trim()
    const lower = query.toLowerCase()
    selectedRecipient = null
    showSendRecipientInput()
    lookup.innerHTML = ''
    updateSendValidation(false)
    if (!query) { lookup.classList.add('hidden'); return }
    const members = (state.members || []).filter((m) => m.account !== state.account)
    if (state.account && lower === String(state.account).toLowerCase()) {
      const note = document.createElement('div')
      note.className = 'wallet-send-note'
      note.textContent = 'You cannot send to yourself.'
      lookup.appendChild(note)
      lookup.classList.remove('hidden')
      return
    }
    const exact = members.find((m) => m.account.toLowerCase() === lower)
    if (exact) { selectSendRecipient(exact); return }
    const matches = members.filter((m) => m.account.toLowerCase().includes(lower))
    if (matches.length) {
      for (const member of matches.slice(0, 20)) {
        const item = document.createElement('button')
        item.type = 'button'
        item.className = 'wallet-send-match'
        item.innerHTML = '<span class="wallet-send-match__role"></span><span class="wallet-send-match__id"></span>'
        item.querySelector('.wallet-send-match__role').textContent = roleLabel(member)
        item.querySelector('.wallet-send-match__id').textContent = member.account
        item.addEventListener('click', () => selectSendRecipient(member))
        lookup.appendChild(item)
      }
      if (matches.length > 20) {
        const note = document.createElement('div')
        note.className = 'wallet-send-note'
        note.textContent = 'Showing 20 matches. Keep typing to narrow it down.'
        lookup.appendChild(note)
      }
      lookup.classList.remove('hidden')
      return
    }
    if (isFloId(query)) {
      lookup.classList.remove('hidden')
      selectSendRecipient({ account: query, role: 'recipient', external: true })
      return
    }
    if (query.length >= 20) {
      const note = document.createElement('div')
      note.className = 'wallet-send-note'
      note.textContent = 'Enter a valid FLO ID.'
      lookup.appendChild(note)
      lookup.classList.remove('hidden')
    } else {
      lookup.classList.add('hidden')
    }
  }

  function setFieldError (id, message) {
    const el = document.getElementById(id)
    if (!el) return
    el.textContent = message || ''
    el.classList.toggle('hidden', !message)
  }

  function updateSendValidation (showError = false) {
    const d = decimalsOf(state)
    const hint = document.getElementById('wallet_send_available')
    if (hint) hint.textContent = state ? 'Available: ' + formatCredits(state.balance || 0, d) : ''
    const raw = els.sendAmount ? els.sendAmount.value : ''
    const amount = parseCredits(raw, d)
    const balance = BigInt((state && state.balance) || 0)
    let message = ''
    let valid = true
    if (!raw) {
      valid = false
    } else if (!amount) {
      valid = false
      if (showError) message = d > 0
        ? 'Enter an amount greater than 0 with up to ' + d + ' decimal places.'
        : 'Enter a whole number greater than 0.'
    } else if (BigInt(amount) > balance) {
      valid = false
      message = 'Not enough balance. Available: ' + formatCredits((state && state.balance) || 0, d) + '.'
    }
    if (!selectedRecipient) valid = false
    const error = document.getElementById('wallet_send_error')
    if (error) {
      error.textContent = message
      error.classList.toggle('hidden', !message)
    }
    if (els.sendButton) els.sendButton.disabled = !valid
    return valid
  }

  function resetSendSheet () {
    selectedRecipient = null
    showSendRecipientInput()
    if (els.sendTo) els.sendTo.value = ''
    const lookup = document.getElementById('wallet_send_lookup')
    if (lookup) { lookup.innerHTML = ''; lookup.classList.add('hidden') }
    const form = document.getElementById('wallet_send_form')
    const review = document.getElementById('wallet_send_review')
    const success = document.getElementById('wallet_send_success')
    const failure = document.getElementById('wallet_send_failure')
    if (form) form.classList.remove('hidden')
    if (review) review.classList.add('hidden')
    if (success) success.classList.add('hidden')
    if (failure) failure.classList.add('hidden')
    updateSendValidation(false)
  }

  function reviewSend () {
    if (!current) return
    if (!selectedRecipient) lookupSendRecipient()
    if (!selectedRecipient) {
      const lookup = document.getElementById('wallet_send_lookup')
      if (lookup) {
        lookup.innerHTML = '<div class="wallet-send-note">Enter a valid FLO ID.</div>'
        lookup.classList.remove('hidden')
      }
      return
    }
    if (!updateSendValidation(true)) return
    const amount = parseCredits(els.sendAmount.value, decimalsOf(state))
    clearError()
    const toLabel = roleLabel(selectedRecipient) + ' ' + selectedRecipient.account
    const amt = document.getElementById('wallet_send_review_amount')
    const to = document.getElementById('wallet_send_review_to')
    if (amt) amt.textContent = formatCredits(amount, decimalsOf(state))
    if (to) to.textContent = toLabel
    const form = document.getElementById('wallet_send_form')
    const review = document.getElementById('wallet_send_review')
    if (form) form.classList.add('hidden')
    if (review) review.classList.remove('hidden')
  }

  function showSendSuccess (amount, toLabel, toAddress, pending) {
    const form = document.getElementById('wallet_send_form')
    const review = document.getElementById('wallet_send_review')
    const success = document.getElementById('wallet_send_success')
    const title = document.getElementById('wallet_send_success_title')
    const text = document.getElementById('wallet_send_success_text')
    const failure = document.getElementById('wallet_send_failure')
    if (form) form.classList.add('hidden')
    if (review) review.classList.add('hidden')
    if (failure) failure.classList.add('hidden')
    if (success) success.classList.remove('hidden')
    replayTick(success)
    if (title) title.textContent = pending ? 'Queued' : 'Sent'
    if (text) text.textContent = pending
      ? formatCredits(amount, decimalsOf(state)) + ' queued — waiting for the holder to connect'
      : formatCredits(amount, decimalsOf(state)) + ' sent'
    const address = document.getElementById('wallet_send_success_address')
    if (address) address.textContent = toAddress || ''
  }

  function formatTxDate (ts) {
    const date = new Date(ts)
    const day = date.getDate()
    const suffix = day % 10 === 1 && day !== 11 ? 'st'
      : day % 10 === 2 && day !== 12 ? 'nd'
      : day % 10 === 3 && day !== 13 ? 'rd' : 'th'
    const month = date.toLocaleString(undefined, { month: 'short' })
    const time = date.toLocaleString(undefined, { hour: 'numeric', minute: '2-digit' })
    return `${day}${suffix} ${month} ${date.getFullYear()}, ${time}`
  }

  function txTimeValue (tx) {
    if (tx && typeof tx.ts === 'number') return tx.ts
    const match = String(tx && tx.txId || '').match(/^[a-z]+-(\d{13})-/)
    return match ? Number(match[1]) : null
  }

  function showSendFailure (message) {
    const form = document.getElementById('wallet_send_form')
    const review = document.getElementById('wallet_send_review')
    const success = document.getElementById('wallet_send_success')
    const failure = document.getElementById('wallet_send_failure')
    const text = document.getElementById('wallet_send_failure_text')
    if (form) form.classList.add('hidden')
    if (review) review.classList.add('hidden')
    if (success) success.classList.add('hidden')
    if (failure) failure.classList.remove('hidden')
    if (text) text.textContent = message || 'The transfer was not accepted.'
  }

  function openTxDetail (tx, label, kind, signed) {
    closeSheet()
    const sheet = document.getElementById('wallet_tx_sheet')
    if (!sheet) return
    const set = (id, value) => { const el = document.getElementById(id); if (el) el.textContent = value || '—' }
    const title = document.getElementById('wallet_tx_title')
    const amountEl = document.getElementById('wallet_tx_amount')
    const statusEl = document.getElementById('wallet_tx_status')
    const txIcon = document.getElementById('wallet_tx_icon')
    const txHeadline = document.getElementById('wallet_tx_headline')
    const txType = document.getElementById('wallet_tx_type')
    const isHolderAdded = tx.type === 'ADD_MEMBER'
    if (txIcon) {
      txIcon.innerHTML = TX_ICONS[kind] || TX_ICONS.other
      txIcon.className = 'wallet-tx-detail__icon wallet-tx-detail__icon--' + (kind || 'other')
    }
    if (txType) txType.textContent = isHolderAdded ? 'Holder added' : (label || 'Transaction')
    if (txHeadline) txHeadline.classList.toggle('hidden', isHolderAdded)
    if (title) title.textContent = 'Transaction details'
    if (amountEl) {
      amountEl.textContent = tx.amount ? signed + formatCredits(tx.amount, decimalsOf(state)) : '—'
      amountEl.classList.toggle('hidden', isHolderAdded)
    }
    const status = tx.status || 'accepted'
    if (statusEl) {
      statusEl.textContent = status
      statusEl.className = 'wallet-tx-detail__status' + (status === 'rejected' ? ' rejected' : status === 'failed' ? ' failed' : status === 'pending' ? ' pending' : '')
      statusEl.classList.toggle('hidden', isHolderAdded)
    }
    const fromLabel = document.getElementById('wallet_tx_from_label')
    const toLabel = document.getElementById('wallet_tx_to_label')
    if (fromLabel) fromLabel.textContent = isHolderAdded ? 'Issuer' : 'From'
    if (toLabel) toLabel.textContent = isHolderAdded ? 'Holder' : 'To'
    set('wallet_tx_from', isHolderAdded ? (tx.signer || '') : (tx.from || tx.signer || ''))
    set('wallet_tx_to', isHolderAdded ? (tx.account || '') : (tx.to || tx.account || ''))
    const time = txTimeValue(tx)
    set('wallet_tx_time', time ? formatTxDate(time) : '—')
    const timeRow = document.getElementById('wallet_tx_time_row')
    if (timeRow) timeRow.classList.remove('hidden')
    sheet.classList.remove('hidden')
  }

  function openReceiveSheet () {
    if (!state) return
    closeSheet()
    const sheet = document.getElementById('wallet_receive_sheet')
    const id = document.getElementById('wallet_receive_id')
    if (id) id.textContent = state.account || ''
    if (sheet) sheet.classList.remove('hidden')
  }

  function showIssueSuccess (amount) {
    const form = document.getElementById('wallet_issue_form')
    const success = document.getElementById('wallet_issue_success')
    const failure = document.getElementById('wallet_issue_failure')
    const text = document.getElementById('wallet_issue_success_text')
    if (form) form.classList.add('hidden')
    if (failure) failure.classList.add('hidden')
    if (success) success.classList.remove('hidden')
    replayTick(success)
    const d = decimalsOf(state)
    const one = 10n ** BigInt(d)
    if (text) text.textContent = formatCredits(amount, d) + ' credit' + (BigInt(amount) === one ? '' : 's') + ' issued. Issue done on this phone; others receive it as they sync.'
  }

  function showIssueFailure (message) {
    if (/SUPPLY_CAP|supply cap/i.test(message || '')) message = 'Supply cap reached.'
    const form = document.getElementById('wallet_issue_form')
    const success = document.getElementById('wallet_issue_success')
    const failure = document.getElementById('wallet_issue_failure')
    const text = document.getElementById('wallet_issue_failure_text')
    if (form) form.classList.add('hidden')
    if (success) success.classList.add('hidden')
    if (failure) failure.classList.remove('hidden')
    if (text) text.textContent = message || 'The issue was not accepted.'
  }

  function escapeText (value) {
    return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
  }

  async function sendCredits () {
    if (busy) return
    if (!current || !selectedRecipient) return showSendFailure('Choose a recipient to send to.')
    if (state && state.snapshotOnly) {
      return showSendFailure('Token snapshot is loaded. Wait for the full token to sync before sending.')
    }
    const d = decimalsOf(state)
    const amount = parseCredits(els.sendAmount.value, d)
    if (!amount) return showSendFailure(d > 0 ? 'Enter an amount greater than 0 with up to ' + d + ' decimal places.' : 'Enter a whole number greater than 0.')
    if (state && BigInt(state.balance || 0) < BigInt(amount)) {
      return showSendFailure('Not enough balance. Available: ' + formatCredits(state.balance || 0, d) + '.')
    }
    clearError()
    const toAddress = selectedRecipient.account
    const toLabel = roleLabel(selectedRecipient) + ' ' + toAddress
    showLoading('Transfer started', 'Sending ' + formatCredits(amount, d) + ' to ' + toLabel)
    const previous = JSON.parse(JSON.stringify(state))
    state.balance = String(BigInt(state.balance || 0) - BigInt(amount))
    state.history = [{
      type: 'TRANSFER',
      amount: String(amount),
      status: 'pending',
      direction: 'out',
      from: state.account,
      to: toAddress,
      ts: Date.now()
    }].concat(state.history || [])
    render()
    setStatus('Sending…')
    const walletId = current.id
    busy = true
    const sendConfirmButton = document.getElementById('wallet_send_confirm')
    if (sendConfirmButton) sendConfirmButton.disabled = true
    const request = Promise.resolve().then(() => window.rmp2p.wallet.send(walletId, toAddress, String(amount)))
    let settled = false
    const timer = setTimeout(() => {
      if (!settled) {
        const detail = document.getElementById('wallet_processing_text')
        if (detail) detail.textContent = 'Still syncing with the network…'
      }
    }, 5000)
    request.then((fresh) => {
      clearTimeout(timer)
      if (current && current.id === walletId && fresh && fresh.balance !== undefined) {
        state = fresh
        render()
        writeWalletCache(fresh)
        saveCache()
      }
      const queued = !!(fresh && fresh.addHolder)
      setStatus(queued ? 'Waiting for holder…' : 'Transfer done on this phone — syncing to others')
      settled = true
      hideLoading()
      showSendSuccess(amount, toLabel, toAddress, queued)
    }).catch((err) => {
      clearTimeout(timer)
      const message = err.message || String(err)
      hideLoading()
      if (/timed out/i.test(message)) {
        if (!settled) {
          setStatus('')
          toast('Not confirmed yet — check history before sending again')
        }
        settled = true
        return
      }
      settled = true
      if (current && current.id === walletId) {
        state = previous
        render()
      }
      setStatus('')
      showSendFailure(message)
    }).finally(() => {
      busy = false
      if (sendConfirmButton) sendConfirmButton.disabled = false
    })
  }

  let approvalTimer = null

  function startApprovalPolling () {
    if (approvalTimer) clearInterval(approvalTimer)
    approvalTimer = setInterval(() => { checkApproval() }, 6000)
  }

  async function checkApproval () {
    if (!current && wallets.length) current = wallets[0]
    if (!current) return showError('Join a token first')
    clearError()
    setStatus('Checking approval…')
    try {
      const st = await window.rmp2p.wallet.stateByKey(current.id, current.assetId || '', current.name, current.writerKey, current.writerSecret)
      const mine = (st.members || []).some((m) => m.account === st.account)
      if (!mine) {
        setStatus('Not approved yet — the admin still has to approve')
        return
      }
      needsInvite = false
      state = st
      current = wallets.find((w) => w.id === st.id) || current
      if (approvalTimer) { clearInterval(approvalTimer); approvalTimer = null }
      render()
      writeWalletCache(st)
      setStatus('')
      saveCache()
    } catch (err) { showError(err.message || String(err)) }
  }

  async function joinWallet () {
    clearError()
    try {
      let code = els.inviteInput.value.trim()
      if (!code) return showError('Paste the invite code first')
      const inviteMatch = code.match(/[?&]invite=([^&]+)/)
      if (inviteMatch) code = decodeURIComponent(inviteMatch[1])
      if (/^[0-9]{6}$/.test(code)) {
        const inv = await window.rmp2p.wallet.fetchInvite(code)
        code = makeV2Code(inv.k, inv.a, Math.floor(inv.exp / 1000))
      }
      const local = await window.rmp2p.wallet.localJoin(code)
      window.rmp2p.wallet.registerHolder(local).catch(() => {})
      const requestCode = local.code
      role = 'holder'
      needsInvite = true
      current = { id: local.key, name: 'Token', assetId: local.asset }
      state = null
      const joinCode = String(Math.floor(100000 + Math.random() * 900000))
      if (els.joinCode) els.joinCode.textContent = joinCode
      if (els.joinCodeBox) els.joinCodeBox.classList.remove('hidden')
      window.rmp2p.wallet.publishCode(joinCode, requestCode).catch(() => {})
      if (els.requestCode) els.requestCode.value = requestCode
      if (els.requestBox) els.requestBox.classList.remove('hidden')
      renderHolder()
      startApprovalPolling()
      setStatus('')
      toast('Join request ready')
      const holderTitle = document.getElementById('wallet_holder_title')
      if (holderTitle) holderTitle.textContent = 'Join request ready'
      saveCache()
    } catch (err) { showError(err.message || String(err)) }
  }

  function renderHolder () {
    els.loading.classList.add('hidden')
    els.content.classList.add('hidden')
    els.holder.classList.remove('hidden')
    const own = document.getElementById('wallet_holder_my_flo')
    if (own) own.textContent = (window.rmp2p && window.rmp2p.floID) || ''
    updateWalletBack()
  }

  function applyCache (cached) {
    if (!cached) return false
    role = cached.role || 'holder'
    adminId = cached.adminId || null
    needsInvite = !!cached.needsInvite
    wallets = Array.isArray(cached.wallets) ? cached.wallets : []

    if (!wallets.length) {
      current = null
      state = null
      showOverview()
      return true
    }

    current = wallets.find((w) => w.id === cached.currentId) || wallets[0]
    state = cached.state || null
    if (!current || !state) return false
    renderSwitcher()
    render()
    setStatus('')
    return true
  }

  function openSheet (kind) {
    const sheet = document.getElementById('wallet_sheet')
    if (!sheet) return
    const issue = document.getElementById('wallet_issue_form')
    const adminTools = document.getElementById('wallet_admin_tools')
    const sendBox = document.getElementById('wallet_send_box')
    const title = document.getElementById('wallet_sheet_title')
    for (const id of [
      'wallet_issue_success', 'wallet_issue_failure',
      'wallet_add_success', 'wallet_add_failure',
      'wallet_send_review', 'wallet_send_success', 'wallet_send_failure'
    ]) {
      const panel = document.getElementById(id)
      if (panel) panel.classList.add('hidden')
    }
    for (const id of ['wallet_issue_form', 'wallet_add_form', 'wallet_send_form']) {
      const form = document.getElementById(id)
      if (form) form.classList.remove('hidden')
    }
    if (els.addStatus) {
      els.addStatus.textContent = ''
      els.addStatus.classList.add('hidden')
    }
    clearError()
    setStatus('')
    setFieldError('wallet_issue_error', '')
    setFieldError('wallet_add_error', '')
    if (els.amount) els.amount.value = ''
    if (els.sendAmount) els.sendAmount.value = ''
    if (els.sendTo) els.sendTo.selectedIndex = 0
    if (els.addHolderId) els.addHolderId.value = ''
    if (els.addRole) els.addRole.value = 'holder'
    if (issue) issue.classList.toggle('hidden', kind !== 'issue')
    if (adminTools) adminTools.classList.toggle('hidden', kind !== 'add')
    if (sendBox) sendBox.classList.toggle('hidden', kind !== 'send')
    if (title) title.textContent = kind === 'issue' ? 'Issue credits' : kind === 'add' ? 'Add member' : 'Send credits'
    if (kind === 'add') {
      const form = document.getElementById('wallet_add_form')
      const success = document.getElementById('wallet_add_success')
      const failure = document.getElementById('wallet_add_failure')
      if (form) form.classList.remove('hidden')
      if (success) success.classList.add('hidden')
      if (failure) failure.classList.add('hidden')
    }
    if (kind === 'issue') {
      const form = document.getElementById('wallet_issue_form')
      const success = document.getElementById('wallet_issue_success')
      const failure = document.getElementById('wallet_issue_failure')
      if (form) form.classList.remove('hidden')
      if (success) success.classList.add('hidden')
      if (failure) failure.classList.add('hidden')
    }
    if (kind === 'send') resetSendSheet()
    sheet.classList.remove('hidden')
  }

  function closeSheet () {
    for (const id of ['wallet_sheet', 'wallet_tx_sheet', 'wallet_receive_sheet']) {
      const sheet = document.getElementById(id)
      if (sheet) sheet.classList.add('hidden')
    }
  }

  function openHistoryPage () {
    const holdersPage = document.getElementById('wallet_holders_page')
    if (holdersPage) holdersPage.classList.add('hidden')
    const holderPage = document.getElementById('wallet_holder_page')
    if (holderPage) holderPage.classList.add('hidden')
    const page = document.getElementById('wallet_history_page')
    if (!page) return
    if (els.overview) els.overview.classList.add('hidden')
    const overview = document.getElementById('wallet_overview')
    if (overview) overview.classList.add('hidden')
    els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.add('hidden')
    if (els.loading) els.loading.classList.add('hidden')
    page.classList.remove('hidden')
    renderHistoryRows(document.getElementById('wallet_history_all'), state.history || [])
    resetWalletScroll()
    updateWalletBack()
  }

  function closeHistoryPage () {
    const page = document.getElementById('wallet_history_page')
    if (page) page.classList.add('hidden')
    showDetail()
  }

  function openCreateScreen () {
    const holdersPage = document.getElementById('wallet_holders_page')
    if (holdersPage) holdersPage.classList.add('hidden')
    const createForm = document.getElementById('wallet_create_form')
    const createSuccess = document.getElementById('wallet_create_success')
    const createFailure = document.getElementById('wallet_create_failure')
    clearError()
    setStatus('')
    if (els.createForm) els.createForm.reset()
    if (createForm) createForm.classList.remove('hidden')
    if (createSuccess) createSuccess.classList.add('hidden')
    if (createFailure) createFailure.classList.add('hidden')
    const holderPage = document.getElementById('wallet_holder_page')
    if (holderPage) holderPage.classList.add('hidden')
    const historyPage = document.getElementById('wallet_history_page')
    if (historyPage) historyPage.classList.add('hidden')
    const screen = document.getElementById('wallet_create_screen')
    const overview = document.getElementById('wallet_overview')
    if (!screen) return
    if (overview) overview.classList.add('hidden')
    els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.add('hidden')
    if (els.loading) els.loading.classList.add('hidden')
    screen.classList.remove('hidden')
    resetWalletScroll()
    updateWalletBack()
  }

  function updateWalletBack () {
    const button = document.getElementById('wallet_close')
    const overview = document.getElementById('wallet_overview')
    const overviewVisible = overview && !overview.classList.contains('hidden')
    const holderVisible = els.holder && !els.holder.classList.contains('hidden')
    const rootVisible = !!overviewVisible || !!holderVisible
    if (button) button.classList.toggle('hidden', rootVisible)
    const nav = document.getElementById('main_navbar')
    const page = document.getElementById('wallet_page')
    const pageVisible = page && !page.classList.contains('hidden')
    if (nav && pageVisible) nav.classList.toggle('hidden', !rootVisible)
  }

  function resetWalletScroll () {
    const body = document.querySelector('.wallet-body')
    if (body) body.scrollTop = 0
  }

  function showDetail () {
    const wasHidden = els.content.classList.contains('hidden')
    const holdersPage = document.getElementById('wallet_holders_page')
    if (holdersPage) holdersPage.classList.add('hidden')
    const holderPage = document.getElementById('wallet_holder_page')
    if (holderPage) holderPage.classList.add('hidden')
    const historyPage = document.getElementById('wallet_history_page')
    if (historyPage) historyPage.classList.add('hidden')
    const createScreen = document.getElementById('wallet_create_screen')
    if (createScreen) createScreen.classList.add('hidden')
    const overview = document.getElementById('wallet_overview')
    if (overview) overview.classList.add('hidden')
    els.content.classList.remove('hidden')
    if (els.holder) els.holder.classList.add('hidden')
    if (els.loading) els.loading.classList.add('hidden')
    if (wasHidden) resetWalletScroll()
    updateWalletBack()
  }

  function showOverview () {
    const overviewEl = document.getElementById('wallet_overview')
    const wasHidden = overviewEl ? overviewEl.classList.contains('hidden') : false
    const holdersPage = document.getElementById('wallet_holders_page')
    if (holdersPage) holdersPage.classList.add('hidden')
    const holderPage = document.getElementById('wallet_holder_page')
    if (holderPage) holderPage.classList.add('hidden')
    const historyPage = document.getElementById('wallet_history_page')
    if (historyPage) historyPage.classList.add('hidden')
    const createScreen = document.getElementById('wallet_create_screen')
    if (createScreen) createScreen.classList.add('hidden')
    const overview = document.getElementById('wallet_overview')
    if (!overview) return
    els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.add('hidden')
    if (els.loading) els.loading.classList.add('hidden')
    overview.classList.remove('hidden')
    renderOverview()
    if (wasHidden) resetWalletScroll()
    updateWalletBack()
  }

  async function prefetchOverviewBalances (options = {}) {
    const force = !!options.force
    const queue = wallets.slice()
    if (!queue.length) return
    const worker = async () => {
      while (queue.length) {
        const wallet = queue.shift()
        const cached = readWalletCache(wallet.id)
        if (!force && cached && !cached.snapshotOnly && !cached.needsBackup && cached.canWrite !== false && cached.balance !== undefined && cached._at && Date.now() - cached._at < 60000) continue
        if (overviewLoading.has(wallet.id)) continue
        overviewLoading.add(wallet.id)
        const overview = document.getElementById('wallet_overview')
        if (overview && !overview.classList.contains('hidden')) renderOverview()
        try {
          const fresh = role === 'issuer'
            ? await window.rmp2p.wallet.state(wallet.id)
            : await window.rmp2p.wallet.stateByKey(wallet.id, wallet.assetId || '', wallet.name, wallet.writerKey, wallet.writerSecret)
          if (fresh && fresh.id) writeWalletCache(fresh)
        } catch {}
        overviewLoading.delete(wallet.id)
        const currentOverview = document.getElementById('wallet_overview')
        if (currentOverview && !currentOverview.classList.contains('hidden')) renderOverview()
      }
    }
    await Promise.all(Array.from({ length: Math.min(4, queue.length) }, () => worker()))
  }

  function renderFloLookup (cards, floID) {
    const draw = (tokens) => {
      cards.innerHTML = ''
      const summary = document.createElement('div')
      summary.className = 'wallet-lookup-summary'
      summary.innerHTML = `
        <div class="wallet-lookup-avatar">F</div>
        <div class="wallet-lookup-summary__body">
          <div class="wallet-lookup-summary__label">Address balances</div>
          <code class="wallet-lookup-id"></code>
          <div class="wallet-lookup-summary__meta">
            <span class="wallet-lookup-chip"></span>
          </div>
        </div>
      `
      summary.querySelector('.wallet-lookup-id').textContent = floID
      summary.querySelector('.wallet-lookup-chip').textContent = tokens.length
        ? tokens.length + (tokens.length === 1 ? ' token' : ' tokens')
        : 'No tokens'
      cards.appendChild(summary)

      if (!tokens.length) {
        const empty = document.createElement('div')
        empty.className = 'wallet-overview-empty wallet-lookup-empty'
        empty.textContent = 'No tokens held by this FLO ID.'
        cards.appendChild(empty)
        return
      }
      for (const token of tokens) {
        const card = document.createElement('div')
        card.className = 'wallet-card wallet-lookup-card'
        card.innerHTML = `
          <div class="wallet-token-icon"></div>
          <div class="wallet-card__main">
            <div class="wallet-card__name"></div>
            <div class="wallet-card__meta"></div>
          </div>
          <div class="wallet-card__balance">
            <strong></strong>
            <small></small>
          </div>
        `
        const tokenIcon = card.querySelector('.wallet-token-icon')
        const name = card.querySelector('.wallet-card__name')
        const meta = card.querySelector('.wallet-card__meta')
        const balance = card.querySelector('.wallet-card__balance strong')
        const supply = card.querySelector('.wallet-card__balance small')
        if (tokenIcon) tokenIcon.textContent = String(token.assetId || token.name || 'T').slice(0, 1).toUpperCase()
        if (name) name.textContent = token.name || 'Token'
        if (meta) meta.textContent = token.assetId || ''
        if (balance) balance.textContent = formatCredits(token.balance, decimalsOf(token))
        if (supply) supply.textContent = token.supply !== undefined ? compactCredits(token.supply, decimalsOf(token)) + ' issued' : ''
        cards.appendChild(card)
      }
    }
    const cached = lookupCache.get(floID)
    if (cached && Date.now() - cached.at < 30000) {
      draw(cached.tokens)
      return
    }
    if (lookupInFlight === floID) {
      cards.innerHTML = '<div class="wallet-overview-empty">Looking up balances…</div>'
      return
    }
    lookupInFlight = floID
    cards.innerHTML = '<div class="wallet-overview-empty">Looking up balances…</div>'
    window.rmp2p.wallet.search(floID).then((result) => {
      const tokens = Array.isArray(result.tokens) ? result.tokens : []
      lookupCache.set(floID, { at: Date.now(), tokens })
      if (lookupInFlight === floID) lookupInFlight = null
      if ((document.getElementById('wallet_search')?.value || '').trim() === floID) renderOverview()
    }).catch(() => {
      if (lookupInFlight === floID) lookupInFlight = null
      cards.innerHTML = '<div class="wallet-overview-empty">Unable to look up balances. Please try again.</div>'
      if (typeof notify === 'function') notify('Balance lookup failed', 'error')
    })
  }

  function renderOverview () {
    const newButton = document.getElementById('wallet_overview_new')
    const heading = document.querySelector('#wallet_overview .wallet-overview__head h3')
    const cards = document.getElementById('wallet_cards')
    if (!cards) return
    const rawQuery = (document.getElementById('wallet_search')?.value || '').trim()
    if (isFloId(rawQuery)) {
      if (heading) heading.textContent = 'Address lookup'
      if (newButton) newButton.classList.add('hidden')
      renderFloLookup(cards, rawQuery)
      return
    }
    if (heading) heading.textContent = 'Tokens'
    if (newButton) newButton.classList.toggle('hidden', role !== 'issuer')
    const query = rawQuery.toLowerCase()
    cards.innerHTML = ''
    const list = wallets.filter((wallet) => {
      if (!query) return true
      return [wallet.name, wallet.assetId].some((value) => String(value || '').toLowerCase().includes(query))
    })
    if (!list.length) {
      const empty = document.createElement('div')
      empty.className = 'wallet-overview-empty'
      if (query) {
        empty.textContent = 'No token matches your search.'
      } else if (role === 'holder' || !wallets.length) {
        // Anyone can read the public token database. A user with no tokens
        // still gets the lookup instead of a dead-end "no wallet" screen.
        empty.innerHTML = `
          <div class="wallet-overview-empty__title">No tokens yet</div>
          <div class="wallet-overview-empty__text">Search any FLO ID above to view the tokens that address holds. Tokens sent to you will appear here automatically.</div>
        `
        const me = (window.rmp2p && window.rmp2p.floID) || ''
        if (me) {
          const idRow = document.createElement('div')
          idRow.className = 'wallet-holder-empty__id wallet-overview-empty__id'
          idRow.innerHTML = '<span>Your FLO ID</span><div class="wallet-id-row"><code class="wallet-id-text"></code><button class="wallet-copy-button" type="button" title="Copy your FLO ID"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg></button></div>'
          idRow.querySelector('code').textContent = me
          idRow.querySelector('button').addEventListener('click', function () {
            copyText(me, this)
            toast('FLO ID copied')
          })
          empty.appendChild(idRow)
        }
      } else {
        empty.textContent = 'No tokens yet.'
      }
      cards.appendChild(empty)
      return
    }
    for (const wallet of list) {
      const cached = readWalletCache(wallet.id)
      const loading = overviewLoading.has(wallet.id) && (!cached || cached.balance === undefined)
      const cardDecimals = decimalsOf(cached && cached.decimals !== undefined ? cached : wallet)
      const issued = cached && cached.supply !== undefined ? compactCredits(cached.supply, cardDecimals) + ' issued' : ''
      const capValue = (cached && cached.cap) || wallet.cap
      const capText = capValue && String(capValue) !== '0' ? ' of ' + compactCredits(capValue, cardDecimals) : ''
      const supplyText = loading ? '' : issued + capText
      const card = document.createElement('button')
      card.className = 'wallet-card'
      card.type = 'button'
      card.innerHTML = `
        <div class="wallet-token-icon"></div>
        <div class="wallet-card__main">
          <div class="wallet-card__name">${escapeText(wallet.name || 'Token')}</div>
          <div class="wallet-card__meta">${escapeText(wallet.assetId || '')} · ${walletRoleName(wallet, cached)}</div>
        </div>
        <div class="wallet-card__balance">
          <strong>${loading ? 'Loading…' : (cached && cached.balance !== undefined ? formatCredits(cached.balance, decimalsOf(cached.decimals !== undefined ? cached : wallet)) : '—')}</strong>
          <small>${supplyText}</small>
        </div>
      `
      const tokenIcon = card.querySelector('.wallet-token-icon')
      if (tokenIcon) tokenIcon.textContent = String(wallet.assetId || wallet.name || 'W').slice(0, 1).toUpperCase()
      card.addEventListener('click', () => {
        viewMode = 'detail'
        showDetail()
        selectWallet(wallet.id)
        saveCache()
      })
      cards.appendChild(card)
    }
  }

  async function load (options = {}) {
    ensureAccountScope()
    clearError()
    const showSync = !!options.fromSync && (options.kind === 'sync' || options.kind === 'pending' || options.kind === 'discover')
    if (els.content.classList.contains('hidden')) setLoading('Opening token…')
    if (showSync) setStatus('Sync started — updating token…')
    else setStatus('')

    try {
      const info = await window.rmp2p.wallet.list()
      role = info.role
      adminId = info.adminId
      needsInvite = !!info.needsInvite
      wallets = info.wallets
      walletAuthRetryAt = 0

      const pending = readPending()
      if (!wallets.length && pending && role !== 'issuer') {
        try {
          const st = await window.rmp2p.wallet.stateByKey(pending.id, pending.assetId, pending.name, pending.writerKey, pending.writerSecret)
          state = st
          rememberWallet(st)
          needsInvite = false
          render()
          setStatus(showSync ? 'Sync finished on this phone' : '')
          saveCache()
          return
        } catch {}
      }

      // Do not auto-create a wallet on a fresh admin device. The encrypted
      // admin profile may still be syncing from the DHT; creating a default
      // wallet here could overwrite the old admin's wallet list.

      if (!wallets.length) {
        // No tokens/membership yet: show the public lookup instead of the
        // holder waiting screen. Receiving tokens will add a wallet here.
        forceOverviewAfterLoad = false
        current = null
        state = null
        viewMode = 'overview'
        showOverview()
        setStatus(showSync ? 'Sync finished on this phone' : '')
        saveCache()
        return
      }

      const keep = current ? wallets.find((w) => w.id === current.id) : null
      const preferred = nextWalletId ? wallets.find((w) => w.id === nextWalletId) : null
      nextWalletId = null
      current = preferred || keep || wallets[0]
      renderSwitcher()
      const preferOverview = wallets.length > 1 || forceOverviewAfterLoad
      if (preferOverview && viewMode !== 'detail') {
        forceOverviewAfterLoad = false
        viewMode = 'overview'
        showOverview()
        setStatus(showSync ? 'Sync finished on this phone' : '')
        saveCache()
        prefetchOverviewBalances({ force: !!options.fromSync })
        return
      }
      forceOverviewAfterLoad = false
      viewMode = 'detail'
      showDetail()
      await selectWallet(current.id)
      setStatus(showSync ? 'Sync finished on this phone' : '')
      saveCache()
    } catch (err) {
      const message = err.message || String(err)
      if (/wallet key not registered|not authorized|wallet bridge is not connected/i.test(message)) {
        if (!walletAuthRetryAt) walletAuthRetryAt = Date.now()
        if (Date.now() - walletAuthRetryAt < 20000) {
          setLoading('Opening token…')
          setTimeout(() => load(), 1000)
          return
        }
      }
      walletAuthRetryAt = 0
      setStatus('')
      showError(message)
    }
  }

  function waitForBridgeThenLoad () {
    if (bridgeWait) clearInterval(bridgeWait)
    const hasView = !els.content.classList.contains('hidden') ||
      (els.holder && !els.holder.classList.contains('hidden'))
    if (hasView) setStatus('')
    else setLoading('Opening token…')
    const started = Date.now()
    bridgeWait = setInterval(() => {
      if (window.rmp2p && window.rmp2p.active && window.rmp2p.wallet) {
        clearInterval(bridgeWait)
        bridgeWait = null
        load()
      } else if (Date.now() - started > 25000) {
        clearInterval(bridgeWait)
        bridgeWait = null
        showError('Opening the token is taking longer than usual. Please try again.')
      }
    }, 300)
  }

  async function issue (event) {
    event.preventDefault()
    if (!current || busy) return
    if (state && state.snapshotOnly) {
      setFieldError('wallet_issue_error', 'Token snapshot is loaded. Wait for the full token to sync before issuing.')
      return
    }
    const d = decimalsOf(state)
    const amount = parseCredits(els.amount.value, d)
    setFieldError('wallet_issue_error', '')
    if (!amount) {
      setFieldError('wallet_issue_error', d > 0
        ? 'Enter an amount greater than 0 with up to ' + d + ' decimal places.'
        : 'Enter a whole number greater than 0.')
      return
    }
    if (state && state.cap !== undefined && state.cap !== null) {
      try {
        const cap = BigInt(state.cap)
        const supply = BigInt(state.supply || 0)
        if (supply + BigInt(amount) > cap) {
          const remaining = cap > supply ? cap - supply : 0n
          setFieldError('wallet_issue_error', 'Supply cap reached. You can issue up to ' + formatCredits(remaining, d) + ' more.')
          return
        }
      } catch {}
    }

    if (!state) {
      setFieldError('wallet_issue_error', 'Token state is not loaded yet. Wait for sync and try again.')
      return
    }
    busy = true
    clearError()
    showLoading('Issue started', 'Issuing ' + formatCredits(amount, d) + ' credits')
    const previous = JSON.parse(JSON.stringify(state))
    state.balance = String(BigInt(state.balance || 0) + BigInt(amount))
    state.supply = String(BigInt(state.supply || 0) + BigInt(amount))
    state.history = [{ type: 'ISSUE', amount: String(amount), status: 'pending' }].concat(state.history || [])
    render()
    setStatus('Issuing…')
    const walletId = current.id
    const request = Promise.resolve().then(() => window.rmp2p.wallet.issue(walletId, String(amount)))
    let settled = false
    const timer = setTimeout(() => {
      if (!settled) {
        const detail = document.getElementById('wallet_processing_text')
        if (detail) detail.textContent = 'Still syncing with the network…'
      }
    }, 5000)
    request.then((fresh) => {
      clearTimeout(timer)
      if (current && current.id === walletId && fresh && fresh.balance !== undefined) {
        state = fresh
        render()
        writeWalletCache(fresh)
        saveCache()
      }
      els.amount.value = ''
      setStatus('')
      settled = true
      hideLoading()
      showIssueSuccess(amount)
    }).catch((err) => {
      clearTimeout(timer)
      hideLoading()
      const message = err.message || String(err)
      if (/timed out/i.test(message)) {
        if (!settled) {
          setStatus('')
          toast('Issued — syncing')
        }
        settled = true
        return
      }
      settled = true
      if (current && current.id === walletId) {
        state = previous
        render()
      }
      setStatus('')
      showIssueFailure(message)
    }).finally(() => { busy = false })
  }

  async function create (event) {
    event.preventDefault()
    if (busy) return
    const form = new FormData(els.createForm)
    busy = true
    clearError()
    try {
      showLoading('Creating token…', 'Setting up the new ledger')
      const rawDecimals = String(form.get('decimals') || '').trim()
      const decimals = rawDecimals === '' ? 4 : Number(rawDecimals)
      if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new Error('Decimals must be a whole number between 0 and 18.')
      const cap = parseCredits(form.get('cap'), decimals)
      if (!cap) throw new Error('Enter a supply cap greater than 0 with up to ' + decimals + ' decimal places.')
      const created = await window.rmp2p.wallet.create({
        name: form.get('name'),
        assetId: form.get('assetId'),
        cap,
        decimals
      })
      createdWalletId = created.id
      hideLoading()
      els.createForm.reset()
      const createForm = document.getElementById('wallet_create_form')
      const success = document.getElementById('wallet_create_success')
      const failure = document.getElementById('wallet_create_failure')
      const text = document.getElementById('wallet_create_success_text')
      if (createForm) createForm.classList.add('hidden')
      if (failure) failure.classList.add('hidden')
      if (success) success.classList.remove('hidden')
      replayTick(success)
      if (text) text.textContent = (created.name || form.get('name')) + ' · ' + (created.assetId || form.get('assetId'))
    } catch (err) {
      hideLoading()
      const createForm = document.getElementById('wallet_create_form')
      const success = document.getElementById('wallet_create_success')
      const failure = document.getElementById('wallet_create_failure')
      const text = document.getElementById('wallet_create_failure_text')
      if (createForm) createForm.classList.add('hidden')
      if (success) success.classList.add('hidden')
      if (failure) failure.classList.remove('hidden')
      if (text) text.textContent = err.message || String(err)
    } finally {
      busy = false
    }
  }

  function open () {
    ensureAccountScope()
    forceOverviewAfterLoad = true
    viewMode = 'overview'
    updateWalletBack()
    document.body.style.overflow = 'hidden'
    clearError()
    const search = document.getElementById('wallet_search')
    if (search) search.value = ''

    // Show the last view immediately while the bridge refreshes.
    applyCache(readCache())

    if (window.rmp2p && window.rmp2p.active && window.rmp2p.wallet) {
      load()
    } else {
      waitForBridgeThenLoad()
    }
  }

  function close () {
    hideLoading()
    closeSheet()
    document.body.style.overflow = ''
    viewMode = 'auto'
    if (location.hash === '#/wallet_page') location.hash = '#/chat_page'
  }

  function handleBack () {
    if (overlay.classList.contains('hidden')) return false
    const sheet = document.getElementById('wallet_sheet')
    const txSheet = document.getElementById('wallet_tx_sheet')
    const receiveSheet = document.getElementById('wallet_receive_sheet')
    if ((sheet && !sheet.classList.contains('hidden')) ||
        (txSheet && !txSheet.classList.contains('hidden')) ||
        (receiveSheet && !receiveSheet.classList.contains('hidden'))) {
      closeSheet()
      return true
    }
    const holderPage = document.getElementById('wallet_holder_page')
    if (holderPage && !holderPage.classList.contains('hidden')) { closeHolderPage(); return true }
    const holdersPage = document.getElementById('wallet_holders_page')
    if (holdersPage && !holdersPage.classList.contains('hidden')) { closeHoldersPage(); return true }
    const historyPage = document.getElementById('wallet_history_page')
    if (historyPage && !historyPage.classList.contains('hidden')) { closeHistoryPage(); return true }
    const createScreen = document.getElementById('wallet_create_screen')
    if (createScreen && !createScreen.classList.contains('hidden')) {
      viewMode = wallets.length > 1 ? 'overview' : 'detail'
      if (viewMode === 'overview') showOverview()
      else { showDetail(); if (current) selectWallet(current.id) }
      return true
    }
    if (viewMode === 'detail' && wallets.length) {
      viewMode = 'overview'
      showOverview()
      return true
    }
    close()
    return true
  }

  window.addEventListener('hashchange', () => {
    if (!location.hash.startsWith('#/wallet_page')) {
      hideLoading()
      closeSheet()
      document.body.style.overflow = ''
      viewMode = 'auto'
    }
  })

  if (els.close) els.close.addEventListener('click', () => { handleBack() })
  if (els.refresh) els.refresh.addEventListener('click', () => load())
  if (els.makeInvite) els.makeInvite.addEventListener('click', makeInvite)
  if (els.copyInvite) els.copyInvite.addEventListener('click', copyInvite)
  if (els.approveButton) els.approveButton.addEventListener('click', approveHolder)
  if (els.sendButton) els.sendButton.addEventListener('click', reviewSend)
  if (els.joinButton) els.joinButton.addEventListener('click', joinWallet)
  if (els.copyRequest) els.copyRequest.addEventListener('click', () => copyText(els.requestCode.value, els.copyRequest))
  if (els.addHolder) els.addHolder.addEventListener('click', addHolderByFlo)
  els.issueForm.addEventListener('submit', issue)
  els.createForm.addEventListener('submit', create)
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !overlay.classList.contains('hidden')) close()
  })

  function openWithInvite (invite) {
    overlay.classList.remove('hidden')
    document.body.style.overflow = 'hidden'
    clearError()
    if (els.loading) els.loading.classList.add('hidden')
    if (els.content) els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.remove('hidden')
    if (els.requestBox) els.requestBox.classList.add('hidden')
    if (els.inviteInput) els.inviteInput.value = invite
    const title = document.getElementById('wallet_holder_title')
    if (title) title.textContent = 'Join this token'
    setStatus('Invite loaded — joining…')
    if (invite) setTimeout(() => joinWallet(), 800)
  }

  function openWithLink (query) {
    try {
      const params = new URLSearchParams(query || '')
      const key = params.get('k')
      const asset = params.get('a') || ''
      const exp = Number(params.get('exp'))
      if (key) {
        if (!Number.isFinite(exp) || exp <= Date.now()) {
          openWithCode('')
          showError('Invite link has expired')
          return
        }
        const v2 = makeV2Code(key, asset, Math.floor(exp / 1000))
        openWithInvite(v2)
        return
      }
    } catch {}
    openWithCode(new URLSearchParams(query || '').get('code') || '')
  }

  function openWithCode (code) {
    overlay.classList.remove('hidden')
    document.body.style.overflow = 'hidden'
    clearError()
    if (els.loading) els.loading.classList.add('hidden')
    if (els.content) els.content.classList.add('hidden')
    if (els.holder) els.holder.classList.remove('hidden')
    if (els.requestBox) els.requestBox.classList.add('hidden')
    if (els.inviteInput) els.inviteInput.value = code
    const title = document.getElementById('wallet_holder_title')
    if (title) title.textContent = 'Join this token'
    setStatus('Joining token…')
    setTimeout(() => joinWallet(), 400)
  }

  const MANIFEST_CAP = 'e64b7108eacce47cfc61ac850568f55f8b15b82ec5ed78c4ec597b036e2a1498'
  const MANIFEST_NS = '4144eea531e483d54e0c14f4ca68e0644f355343ff6fcb0f005200e12cd747cb'

  function writerCoreKeyFromPublic (publicKeyHex) {
    const pk = hexToBytes(publicKeyHex)
    const manifest = new Uint8Array(6 + 32 + 32)
    manifest.set([1, 0, 0, 1, 1, 0])
    manifest.set(hexToBytes(MANIFEST_NS), 6)
    manifest.set(pk, 38)
    const input = new Uint8Array(32 + manifest.length)
    input.set(hexToBytes(MANIFEST_CAP))
    input.set(manifest, 32)
    return bytesToHex(window.blake2b(input, null, 32))
  }

  function bytesToHex (bytes) {
    return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('')
  }

  function replayTick (panel) {
    if (!panel) return
    const mark = panel.querySelector('.wallet-send-success__mark--tick')
    if (!mark) return
    const clone = mark.cloneNode(true)
    mark.replaceWith(clone)
  }

  function showAddSuccess (id, role = 'holder') {
    const form = document.getElementById('wallet_add_form')
    const success = document.getElementById('wallet_add_success')
    const failure = document.getElementById('wallet_add_failure')
    const text = document.getElementById('wallet_add_success_text')
    const address = document.getElementById('wallet_add_success_address')
    if (form) form.classList.add('hidden')
    if (failure) failure.classList.add('hidden')
    if (success) success.classList.remove('hidden')
    replayTick(success)
    if (text) text.textContent = role === 'allocator'
      ? 'The allocator can now issue credits and send this token.'
      : 'The holder can now send and receive this token.'
    if (address) address.textContent = id || ''
    if (els.addHolderId) els.addHolderId.value = ''
    if (typeof notify === 'function') notify(role === 'allocator' ? 'Allocator added' : 'Holder added', 'success')
  }

  function showAddFailure (message) {
    const form = document.getElementById('wallet_add_form')
    const success = document.getElementById('wallet_add_success')
    const failure = document.getElementById('wallet_add_failure')
    const text = document.getElementById('wallet_add_failure_text')
    if (form) form.classList.add('hidden')
    if (success) success.classList.add('hidden')
    if (failure) failure.classList.remove('hidden')
    if (text) text.textContent = message || 'The holder has not responded yet. This will update automatically if they join later.'
  }

  async function waitForHolder (walletId, account, timeoutMs = 60000) {
    const started = Date.now()
    let slow = false
    while (Date.now() - started < timeoutMs) {
      try {
        const fresh = window.rmp2p.wallet.members
          ? await window.rmp2p.wallet.members(walletId)
          : await window.rmp2p.wallet.state(walletId)
        if ((fresh.members || []).some((m) => m.account === account)) return true
      } catch {}
      if (!slow && Date.now() - started > 8000) {
        slow = true
        const detail = document.getElementById('wallet_processing_text')
        if (detail) detail.textContent = 'Still waiting for the holder…'
      }
      await new Promise((resolve) => setTimeout(resolve, 250))
    }
    return false
  }

  async function addHolderByFlo () {
    if (!isIssuer() || !state) return
    const id = (els.addHolderId ? els.addHolderId.value : '').trim()
    const role = (els.addRole && els.addRole.value) === 'allocator' ? 'allocator' : 'holder'
    setFieldError('wallet_add_error', '')
    if (!id) { setFieldError('wallet_add_error', 'Enter the member FLO ID'); return }
    if (id === state.account) { setFieldError('wallet_add_error', 'You cannot add yourself as a member.'); return }
    if ((state.members || []).some((m) => m.account === id)) {
      setFieldError('wallet_add_error', 'This FLO ID is already a member of this token.')
      return
    }
    clearError()
    const walletId = current ? current.id : state.id
    saveAddPending({ walletId, account: id, role, at: Date.now(), owner: window.rmp2p.floID })
    showLoading(role === 'allocator' ? 'Adding allocator…' : 'Adding holder…', 'Waiting for the member to respond')
    try {
      await window.rmp2p.wallet.noteAddRole(walletId, id, role)
      const addPayload = {
        op: 'add-request',
        walletKey: state.key,
        assetId: state.assetId,
        decimals: Number.isInteger(state.decimals) ? state.decimals : 0,
        name: state.name,
        role,
        to: id
      }
      const signedAdd = await window.rmp2p.wallet.signAddRequest(addPayload)
      await window.rmp2p.wallet.sendControl(id, { ...addPayload, proof: signedAdd && signedAdd.proof })
      const found = await waitForHolder(walletId, id)
      if (!found) throw new Error('The member did not respond yet. Ask them to open the app and try again.')
      hideLoading()
      clearAddPending()
      showAddSuccess(id, role)
      window.rmp2p.wallet.state(walletId).then((fresh) => {
        if (current && current.id === walletId) {
          state = fresh
          render()
          saveCache()
        }
      }).catch(() => {})
    } catch (err) {
      hideLoading()
      const message = /did not respond/i.test(err.message || '')
        ? 'Still waiting for the member. This will update automatically if they join later.'
        : (err.message || String(err))
      showAddFailure(message)
    }
  }

  function ensureAccountScope () {
    try {
      const me = window.rmp2p && window.rmp2p.floID
      if (!me) return
      const key = 'ranchimall-wallet-account'
      if (localStorage.getItem(key) === me) return
      localStorage.removeItem('ranchimall-wallet-controls-v1')
      localStorage.removeItem(PENDING_KEY)
      localStorage.removeItem(ADD_PENDING_KEY)
      for (const storageKey of Object.keys(localStorage)) {
        if (storageKey.startsWith(CACHE_KEY + ':') ||
            storageKey.startsWith('ranchimall-wallet-state-')) {
          localStorage.removeItem(storageKey)
        }
      }
      state = null
      wallets = []
      current = null
      role = 'holder'
      adminId = null
      needsInvite = false
      viewMode = 'auto'
      forceOverviewAfterLoad = true
      nextWalletId = null
      createdWalletId = null
      overviewLoading.clear()
      for (const id of [
        'wallet_content', 'wallet_overview', 'wallet_holder',
        'wallet_create_screen', 'wallet_history_page', 'wallet_holder_page',
        'wallet_sheet', 'wallet_tx_sheet', 'wallet_receive_sheet',
        'wallet_processing'
      ]) {
        const el = document.getElementById(id)
        if (el) el.classList.add('hidden')
      }
      if (els.loading) els.loading.classList.remove('hidden')
      localStorage.setItem(key, me)
    } catch {}
  }

  const actionSend = document.getElementById('wallet_action_send')
  if (actionSend) actionSend.addEventListener('click', () => openSheet('send'))
  const actionIssue = document.getElementById('wallet_action_issue')
  if (actionIssue) actionIssue.addEventListener('click', () => openSheet('issue'))
  const actionAdd = document.getElementById('wallet_action_add')
  if (actionAdd) actionAdd.addEventListener('click', openHoldersPage)
  const holdersAddButton = document.getElementById('wallet_holders_add')
  if (holdersAddButton) holdersAddButton.addEventListener('click', () => openSheet('add'))
  const holderRoleButton = document.getElementById('wallet_holder_role_button')
  if (holderRoleButton) holderRoleButton.addEventListener('click', () => { changeHolderRole().catch(() => {}) })
  const myFloCopy = document.getElementById('wallet_my_flo_copy')
  if (myFloCopy) myFloCopy.addEventListener('click', () => {
    if (!state) return
    copyText(state.account, myFloCopy)
    setStatus('')
    toast('FLO ID copied')
  })
  const issuerCopy = document.getElementById('wallet_issuer_copy')
  if (issuerCopy) issuerCopy.addEventListener('click', () => {
    const el = document.getElementById('wallet_issuer_id')
    if (!el || !el.textContent) return
    copyText(el.textContent, issuerCopy)
    setStatus('')
    toast('Issuer FLO ID copied')
  })
  const holderMyCopy = document.getElementById('wallet_holder_my_copy')
  if (holderMyCopy) holderMyCopy.addEventListener('click', () => {
    const el = document.getElementById('wallet_holder_my_flo')
    if (!el || !el.textContent) return
    copyText(el.textContent, holderMyCopy)
    toast('FLO ID copied')
  })
  const actionReceive = document.getElementById('wallet_action_receive')
  if (actionReceive) actionReceive.addEventListener('click', openReceiveSheet)
  if (els.sendTo) els.sendTo.addEventListener('input', lookupSendRecipient)
  if (els.sendAmount) els.sendAmount.addEventListener('input', () => updateSendValidation(true))
  if (els.amount) els.amount.addEventListener('input', () => setFieldError('wallet_issue_error', ''))
  if (els.addHolderId) els.addHolderId.addEventListener('input', () => setFieldError('wallet_add_error', ''))
  const sendConfirm = document.getElementById('wallet_send_confirm')
  if (sendConfirm) sendConfirm.addEventListener('click', sendCredits)
  const sendBack = document.getElementById('wallet_send_back')
  if (sendBack) sendBack.addEventListener('click', () => {
    document.getElementById('wallet_send_review').classList.add('hidden')
    document.getElementById('wallet_send_form').classList.remove('hidden')
  })
  const sendDone = document.getElementById('wallet_send_done')
  if (sendDone) sendDone.addEventListener('click', closeSheet)
  const sendFailureDone = document.getElementById('wallet_send_failure_done')
  if (sendFailureDone) sendFailureDone.addEventListener('click', closeSheet)
  const issueDone = document.getElementById('wallet_issue_done')
  if (issueDone) issueDone.addEventListener('click', closeSheet)
  const issueFailureDone = document.getElementById('wallet_issue_failure_done')
  if (issueFailureDone) issueFailureDone.addEventListener('click', closeSheet)
  const addDone = document.getElementById('wallet_add_done')
  if (addDone) addDone.addEventListener('click', closeSheet)
  const addFailureDone = document.getElementById('wallet_add_failure_done')
  if (addFailureDone) addFailureDone.addEventListener('click', closeSheet)
  const addSuccessCopy = document.getElementById('wallet_add_success_copy')
  if (addSuccessCopy) addSuccessCopy.addEventListener('click', () => {
    const address = document.getElementById('wallet_add_success_address')
    if (address) copyText(address.textContent, addSuccessCopy)
  })
  const receiveCopy = document.getElementById('wallet_receive_copy')
  if (receiveCopy) receiveCopy.addEventListener('click', () => {
    if (!state) return
    copyText(state.account, receiveCopy)
    setStatus('')
    toast('FLO ID copied')
  })
  for (const id of ['wallet_receive_close', 'wallet_tx_close']) {
    const el = document.getElementById(id)
    if (el) el.addEventListener('click', closeSheet)
  }
  for (const id of ['wallet_receive_backdrop', 'wallet_tx_backdrop']) {
    const el = document.getElementById(id)
    if (el) el.addEventListener('click', closeSheet)
  }
  for (const [codeId, buttonId] of [['wallet_tx_from', 'wallet_tx_from_copy'], ['wallet_tx_to', 'wallet_tx_to_copy']]) {
    const button = document.getElementById(buttonId)
    if (button) button.addEventListener('click', () => {
      const code = document.getElementById(codeId)
      if (code) copyText(code.textContent, button)
    })
  }
  const sheetClose = document.getElementById('wallet_sheet_close')
  if (sheetClose) sheetClose.addEventListener('click', closeSheet)
  const sheetBackdrop = document.getElementById('wallet_sheet_backdrop')
  if (sheetBackdrop) sheetBackdrop.addEventListener('click', closeSheet)

  const holdersSearch = document.getElementById('wallet_holders_search')
  if (holdersSearch) holdersSearch.addEventListener('input', renderHoldersPage)
  const historyMore = document.getElementById('wallet_history_more')
  if (historyMore) historyMore.addEventListener('click', openHistoryPage)
  const historyBack = document.getElementById('wallet_history_back')
  if (historyBack) historyBack.addEventListener('click', closeHistoryPage)
  const holderBack = document.getElementById('wallet_holder_back')
  if (holderBack) holderBack.addEventListener('click', closeHolderPage)
  const successCopy = document.getElementById('wallet_send_success_copy')
  if (successCopy) successCopy.addEventListener('click', () => {
    const address = document.getElementById('wallet_send_success_address')
    if (address) {
      copyText(address.textContent, successCopy)
      toast('Recipient FLO ID copied')
    }
  })
  const search = document.getElementById('wallet_search')
  if (search) search.addEventListener('input', renderOverview)
  const overviewNew = document.getElementById('wallet_overview_new')
  if (overviewNew) overviewNew.addEventListener('click', openCreateScreen)
  const createCancel = document.getElementById('wallet_create_cancel')
  if (createCancel) createCancel.addEventListener('click', () => {
    viewMode = 'auto'
    load()
  })
  const createOpen = document.getElementById('wallet_create_open')
  if (createOpen) createOpen.addEventListener('click', () => {
    const screen = document.getElementById('wallet_create_screen')
    if (screen) screen.classList.add('hidden')
    viewMode = 'detail'
    nextWalletId = createdWalletId
    load()
  })
  const createDone = document.getElementById('wallet_create_done')
  if (createDone) createDone.addEventListener('click', () => {
    const screen = document.getElementById('wallet_create_screen')
    if (screen) screen.classList.add('hidden')
    viewMode = 'auto'
    load()
  })
  const createFailureDone = document.getElementById('wallet_create_failure_done')
  if (createFailureDone) createFailureDone.addEventListener('click', () => {
    const screen = document.getElementById('wallet_create_screen')
    if (screen) screen.classList.add('hidden')
    viewMode = 'auto'
    load()
  })

  window.walletUI = { open, close, handleBack, openWithInvite, openWithCode, openWithLink, progress: showProgress, refresh: (kind) => load({ fromSync: true, kind }) }

  // A holder can arrive from an invite deep link: ?walletInvite=<code>
  try {
    const params = new URLSearchParams(window.location.search)
    const query = params.get('walletQuery') || params.get('walletInvite')
    if (query) setTimeout(() => openWithLink(query), 1000)
  } catch {}
})()
