<script setup lang="ts">
defineProps<{ label: string; error?: string; id: string }>();
</script>

<template>
  <div class="w-full">
    <label :for="id" class="label-text mb-1 block text-sm">{{ label }}</label>
    <slot />
    <p v-if="error" class="text-error mt-1 text-xs" role="alert">{{ error }}</p>
  </div>
</template>
