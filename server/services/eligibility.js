const { parseJson, nowIso } = require('../lib/helpers');
const { ensureCurrentMembership } = require('./memberships');

function currentLocation(db, userId) {
  return db.prepare('SELECT country_id, state_id, city_id FROM users WHERE id=:id').get({ id: userId });
}

function membershipAllowed(levelsJson, currentLevel) {
  const levels = parseJson(levelsJson, []);
  return !Array.isArray(levels) || levels.length === 0 || levels.map(Number).includes(Number(currentLevel));
}

function locationAllowed({ location, countryId, stateId, cityId, countriesJson }) {
  if (countryId && Number(location?.country_id) !== Number(countryId)) return false;
  if (stateId && Number(location?.state_id) !== Number(stateId)) return false;
  if (cityId && Number(location?.city_id) !== Number(cityId)) return false;
  const countries = parseJson(countriesJson, []);
  if (Array.isArray(countries) && countries.length) {
    const codes = countries.map(String);
    const actual = location?.country_id ? codesForCountry(location, codes) : null;
    if (!actual) return false;
  }
  return true;
}

function codesForCountry(location, codes) {
  return codes.includes(String(location.country_id)) ? String(location.country_id) : null;
}

function taskEligibility(db, user, task) {
  const plan = ensureCurrentMembership(db, user.id);
  const location = currentLocation(db, user.id);
  const now = nowIso();
  if (user.status !== 'active') return { eligible: false, reason: 'Your account is not active.' };
  if (!user.email_verified_at) return { eligible: false, reason: 'Verify your email before submitting tasks.' };
  if (task.status !== 'active') return { eligible: false, reason: 'This task is not currently active.' };
  if (task.starts_at && task.starts_at > now) return { eligible: false, reason: 'This task has not started yet.' };
  if (task.expires_at && task.expires_at <= now) return { eligible: false, reason: 'This task has expired.' };
  if (!membershipAllowed(task.eligible_membership_levels_json, plan.level)) return { eligible: false, reason: `This task requires an eligible membership level.` };
  if (!locationAllowed({ location, countryId: task.target_country_id, stateId: task.target_state_id, cityId: task.target_city_id, countriesJson: task.eligible_countries_json })) {
    return { eligible: false, reason: 'This task is not targeted to your registered location.' };
  }
  const already = db.prepare('SELECT id FROM task_submissions WHERE task_id=:taskId AND user_id=:userId').get({ taskId: task.id, userId: user.id });
  if (already) return { eligible: false, reason: 'You have already submitted this task.' };
  const dayStart = new Date();
  dayStart.setUTCHours(0, 0, 0, 0);
  const daily = Number(db.prepare(`SELECT COUNT(*) AS count FROM task_submissions
    WHERE user_id=:userId AND status <> 'rejected' AND created_at >= :dayStart`).get({ userId: user.id, dayStart: dayStart.toISOString() }).count || 0);
  if (daily >= Number(plan.daily_task_limit)) return { eligible: false, reason: 'You have reached your daily task limit for this membership.' };
  const slotsUsed = Number(db.prepare(`SELECT COUNT(*) AS count FROM task_submissions WHERE task_id=:taskId AND status <> 'rejected'`).get({ taskId: task.id }).count || 0);
  if (Number(task.available_slots) > 0 && slotsUsed >= Number(task.available_slots)) return { eligible: false, reason: 'All task slots have been claimed.' };
  if (task.daily_slots != null) {
    const todayUsed = Number(db.prepare(`SELECT COUNT(*) AS count FROM task_submissions
      WHERE task_id=:taskId AND status <> 'rejected' AND created_at >= :dayStart`).get({ taskId: task.id, dayStart: dayStart.toISOString() }).count || 0);
    if (todayUsed >= Number(task.daily_slots)) return { eligible: false, reason: 'This task has reached its daily availability.' };
  }
  return { eligible: true, reason: null, plan };
}

function surveyEligibility(db, user, survey) {
  const plan = ensureCurrentMembership(db, user.id);
  const location = currentLocation(db, user.id);
  const now = nowIso();
  if (user.status !== 'active') return { eligible: false, reason: 'Your account is not active.' };
  if (!user.email_verified_at) return { eligible: false, reason: 'Verify your email before participating in surveys.' };
  if (survey.status !== 'active') return { eligible: false, reason: 'This survey is not currently active.' };
  if (survey.starts_at && survey.starts_at > now) return { eligible: false, reason: 'This survey has not started yet.' };
  if (survey.expires_at && survey.expires_at <= now) return { eligible: false, reason: 'This survey has expired.' };
  if (!membershipAllowed(survey.eligible_membership_levels_json, plan.level)) return { eligible: false, reason: 'Your membership is not eligible for this survey.' };
  if (!locationAllowed({ location, countryId: survey.target_country_id, stateId: survey.target_state_id, cityId: survey.target_city_id })) return { eligible: false, reason: 'This survey is not targeted to your registered location.' };
  if (db.prepare('SELECT id FROM survey_submissions WHERE survey_id=:surveyId AND user_id=:userId').get({ surveyId: survey.id, userId: user.id })) return { eligible: false, reason: 'You have already submitted this survey.' };
  if (Number(survey.maximum_participants) > 0) {
    const count = Number(db.prepare(`SELECT COUNT(*) AS count FROM survey_submissions WHERE survey_id=:id AND status <> 'rejected'`).get({ id: survey.id }).count || 0);
    if (count >= Number(survey.maximum_participants)) return { eligible: false, reason: 'This survey has reached its participant limit.' };
  }
  return { eligible: true, reason: null, plan };
}

function projectEligibility(db, user, project) {
  const plan = ensureCurrentMembership(db, user.id);
  if (user.status !== 'active' || !user.email_verified_at) return { eligible: false, reason: 'An active, email-verified account is required to invest.' };
  if (!membershipAllowed(project.eligible_membership_levels_json, plan.level)) return { eligible: false, reason: 'Your membership is not eligible for this project.' };
  if (!['published', 'funding'].includes(project.status)) return { eligible: false, reason: 'This project is not accepting investments.' };
  return { eligible: true, reason: null, plan };
}

function miningEligibility(db, user, pack) {
  const plan = ensureCurrentMembership(db, user.id);
  if (user.status !== 'active' || !user.email_verified_at) return { eligible: false, reason: 'An active, email-verified account is required.' };
  if (pack.status !== 'active') return { eligible: false, reason: 'This package is not available.' };
  if (Number(pack.eligibility_enabled) && !membershipAllowed(pack.eligible_membership_levels_json, plan.level)) return { eligible: false, reason: 'Your membership does not qualify for this mining package.' };
  if (!pack.provider_adapter) return { eligible: false, reason: 'No verified mining provider is connected. Purchases are disabled until provider data and operations are validated.' };
  return { eligible: true, reason: null, plan };
}

module.exports = { membershipAllowed, locationAllowed, taskEligibility, surveyEligibility, projectEligibility, miningEligibility, currentLocation };
