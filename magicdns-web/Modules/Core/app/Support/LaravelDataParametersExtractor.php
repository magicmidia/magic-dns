<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use Dedoc\Scramble\Support\Generator\TypeTransformer;
use Dedoc\Scramble\Support\OperationExtensions\ParameterExtractor\ParameterExtractor;
use Dedoc\Scramble\Support\OperationExtensions\RequestBodyExtension;
use Dedoc\Scramble\Support\OperationExtensions\RulesExtractor\GeneratesParametersFromRules;
use Dedoc\Scramble\Support\OperationExtensions\RulesExtractor\ParametersExtractionResult;
use Dedoc\Scramble\Support\RouteInfo;
use ReflectionClass;
use ReflectionNamedType;
use ReflectionParameter;
use Spatie\LaravelData\Data;

/**
 * OpenAPI request bodies of API actions that take a spatie/laravel-data object (Scramble only infers FormRequests):
 * documents the Data class validation rules; constructor parameters with a default are optional.
 */
final class LaravelDataParametersExtractor implements ParameterExtractor
{
    use GeneratesParametersFromRules;

    public function __construct(private TypeTransformer $openApiTransformer) {}

    public function handle(RouteInfo $routeInfo, array $parameterExtractionResults): array
    {
        $dataClass = collect($routeInfo->reflectionAction()?->getParameters() ?? [])
            ->map(fn (ReflectionParameter $p): ?string => $p->getType() instanceof ReflectionNamedType ? $p->getType()->getName() : null)
            ->first(fn (?string $type): bool => $type !== null && is_a($type, Data::class, true));
        if (! is_string($dataClass) || ! is_a($dataClass, Data::class, true)) {
            return $parameterExtractionResults;
        }

        $fields = (new ReflectionClass($dataClass))->getConstructor()?->getParameters() ?? [];
        $optional = array_map(fn (ReflectionParameter $p): string => $p->getName(), array_filter($fields, fn (ReflectionParameter $p): bool => $p->isOptional()));

        // A payload with every field present makes laravel-data emit the rules of the defaulted ones too.
        $rules = $dataClass::getValidationRules(array_fill_keys(array_map(fn (ReflectionParameter $p): string => $p->getName(), $fields), null));
        foreach ($optional as $field) {
            $rules[$field] = array_values(array_filter((array) ($rules[$field] ?? []), fn (mixed $rule): bool => $rule !== 'required'));
        }

        $parameterExtractionResults[] = new ParametersExtractionResult(
            parameters: $this->makeParameters(
                rules: $rules,
                typeTransformer: $this->openApiTransformer,
                in: in_array(mb_strtolower($routeInfo->method), RequestBodyExtension::HTTP_METHODS_WITHOUT_REQUEST_BODY, true) ? 'query' : 'body',
            ),
            schemaName: class_basename($dataClass),
            sourceClass: $dataClass,
        );

        return $parameterExtractionResults;
    }
}
